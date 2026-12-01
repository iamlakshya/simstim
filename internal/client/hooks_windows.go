//go:build windows

package client

import (
	"context"
	"fmt"
	"os/exec"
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
	cmd.WaitDelay = 2 * time.Second
	job, jerr := createHookJob()
	if jerr == nil {
		defer func() {
			_ = windows.TerminateJobObject(job, 1)
			_ = windows.CloseHandle(job)
		}()
		cmd.Cancel = func() error {
			err := windows.TerminateJobObject(job, 1)
			if cmd.Process != nil {
				if kerr := cmd.Process.Kill(); err == nil {
					err = kerr
				}
			}
			if err != nil {
				return fmt.Errorf("terminate hook job: %w", err)
			}
			return nil
		}
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start hook command: %w", err)
	}
	if jerr == nil && cmd.Process != nil {
		if err := assignHookProcessToJob(job, cmd.Process.Pid); err != nil {
			DebugLog().Debug("assign hook process to job object failed", "pid", cmd.Process.Pid, "err", err)
		}
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("wait hook command: %w", err)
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
		return nil
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("open hook process %d: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(proc) }()
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		return fmt.Errorf("assign hook process %d to job: %w", pid, err)
	}
	return nil
}
