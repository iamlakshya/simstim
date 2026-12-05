//go:build windows

package client

import (
	"context"
	"fmt"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func hookShellCommand(ctx context.Context, run string) *exec.Cmd {
	return exec.CommandContext(ctx, "cmd", "/c", run)
}

// runHookCmd assigns the hook process to a Windows Job Object configured with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE and terminates the job on timeout,
// cancellation or exit so spawned descendants cannot outlive the hook run.
func runHookCmd(cmd *exec.Cmd) error {
	if err := runOwnedCmd(cmd, 2*time.Second, true); err != nil {
		return fmt.Errorf("run hook command: %w", err)
	}
	return nil
}

// runOwnedCmd starts cmd suspended, assigns it to a fresh Windows Job Object
// (with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) before resuming its primary thread
// so no descendant can escape job ownership, and fails closed if job creation,
// assignment or resumption fails.
func runOwnedCmd(cmd *exec.Cmd, waitDelay time.Duration, _ bool) error {
	cmd.WaitDelay = waitDelay
	job, err := createHookJob()
	if err != nil {
		return err
	}
	defer func() {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
	}()

	var attr syscall.SysProcAttr
	if cmd.SysProcAttr != nil {
		attr = *cmd.SysProcAttr
	}
	attr.CreationFlags |= windows.CREATE_SUSPENDED
	cmd.SysProcAttr = &attr

	cmd.Cancel = func() error {
		err := windows.TerminateJobObject(job, 1)
		if cmd.Process != nil {
			if kerr := cmd.Process.Kill(); err == nil {
				err = kerr
			}
		}
		if err != nil {
			return fmt.Errorf("terminate job object: %w", err)
		}
		return nil
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start command: %w", err)
	}
	if cmd.Process == nil || cmd.Process.Pid <= 0 {
		_ = cmd.Wait()
		return fmt.Errorf("started command has no valid process ID")
	}
	if err := assignHookProcessToJob(job, cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	if err := resumeProcessThreads(cmd.Process.Pid); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("wait command: %w", err)
	}
	return nil
}

func createHookJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, fmt.Errorf("create hook job object: %w", err)
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0, fmt.Errorf("configure hook job object: %w", err)
	}
	return job, nil
}

func assignHookProcessToJob(job windows.Handle, pid int) error {
	if pid <= 0 {
		return fmt.Errorf("invalid process ID %d", pid)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("open process %d: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(proc) }()
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		return fmt.Errorf("assign process %d to job: %w", pid, err)
	}
	return nil
}

func resumeProcessThreads(pid int) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return fmt.Errorf("snapshot threads for process %d: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(snap) }()

	var entry windows.ThreadEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Thread32First(snap, &entry); err != nil {
		return fmt.Errorf("enumerate threads for process %d: %w", pid, err)
	}
	resumed := 0
	for {
		if entry.OwnerProcessID == uint32(pid) {
			th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, entry.ThreadID)
			if err != nil {
				return fmt.Errorf("open thread %d of process %d: %w", entry.ThreadID, pid, err)
			}
			_, rerr := windows.ResumeThread(th)
			_ = windows.CloseHandle(th)
			if rerr != nil {
				return fmt.Errorf("resume thread %d of process %d: %w", entry.ThreadID, pid, rerr)
			}
			resumed++
		}
		entry.Size = uint32(unsafe.Sizeof(entry))
		if err := windows.Thread32Next(snap, &entry); err != nil {
			break
		}
	}
	if resumed == 0 {
		return fmt.Errorf("no threads found to resume for process %d", pid)
	}
	return nil
}
