package host

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/microvm/vminstall"
)

// SystemdUser reports whether a systemd user manager is running for this user.
func SystemdUser() bool {
	return systemdUserContext(context.Background())
}

func systemdUserContext(ctx context.Context) bool {
	out, code, err := probeSystemdContext(ctx)
	if err != nil {
		return false
	}
	ok, err := interpretSystemdRunning(out, code)
	return err == nil && ok
}

func effectiveLaunchTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 15 * time.Second
	}
	return timeout
}

func launchCommandContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, effectiveLaunchTimeout(timeout))
}

// UnitName is the systemd unit of a session.
func UnitName(id string) string { return brand.UnitPrefix + id + ".service" }

// holderExecutable is the helper binary that holders are started from.
// Tests point it at a copy of the test binary with a shadow terminal next
// to it.
var holderExecutable = os.Executable

// launchHolder starts the holder for m and waits until its socket answers.
func launchHolder(m *Manifest) error {
	return launchHolderContext(context.Background(), m)
}

func launchHolderContext(ctx context.Context, m *Manifest) error {
	return launchSessionProcessContext(ctx, m, "holder", paths.HolderLog(m.ID), 15, 0, 15*time.Second)
}

// launchSupervisor starts the supervisor for a walled session m and waits
// until its session socket answers. For microvm sessions, it first ensures the
// content-addressed dm-verity tools image matching the running helper binary
// exists (building it under a lock if missing) so build errors fail fast with
// an actionable Try: hint.
func launchSupervisor(m *Manifest) error {
	return launchSupervisorContext(context.Background(), m)
}

func launchSupervisorContext(ctx context.Context, m *Manifest) error {
	if isMicroVM(m) {
		exe, err := holderExecutable()
		if err != nil {
			return err
		}
		tctx, cancel := context.WithTimeout(ctx, microvm.DefaultBootTimeout)
		_, err = vminstall.EnsureToolsImageForHelper(tctx, exe, vminstall.ToolsBuildOptions{AllowExt4Fallback: true})
		cancel()
		if err != nil {
			return err
		}
		return launchSessionProcessContext(ctx, m, "supervise", paths.SupervisorLog(m.ID), 20, 4096, microvm.DefaultBootTimeout)
	}
	return launchSessionProcessContext(ctx, m, "supervise", paths.SupervisorLog(m.ID), 30, 4096, 20*time.Second)
}

// launchSessionProcessContext starts subcmd ("holder" or "supervise") for m in
// a systemd user unit (or detached when no user manager runs) and waits until
// paths.Socket(m.ID) answers or ctx ends.
func launchSessionProcessContext(ctx context.Context, m *Manifest, subcmd, logPath string, stopSec, tasksMax int, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	exe, err := holderExecutable()
	if err != nil {
		return err
	}
	// Every warning of the start goes to the session's log before the
	// process opens it, so that the log has one writer while it runs. The
	// report of a failed start reads only what came after them.
	var from int64
	hasSystemd, err := userManagerScopeWanted(ctx)
	if err != nil {
		return fmt.Errorf("check systemd user manager before starting %s: %w", subcmd, err)
	}
	if hasSystemd {
		// All sessions together stay below the host's memory minus the
		// reserve. Without that limit the session still starts, under its
		// own cap.
		if err := limitSessionsContext(ctx, DefaultMemoryMax()); err != nil {
			warnSession(m.ID, "could not limit the memory of all sessions", "err", err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		unit := UnitName(m.ID)
		args := []string{"--user", "--quiet", "--collect",
			"--unit=" + unit, "--slice=" + brand.Slice,
			// SIGTERM goes to the main process only, which stops its children
			// itself and records why; anything left is killed after the timeout.
			"-p", "KillMode=mixed",
			"-p", fmt.Sprintf("TimeoutStopSec=%d", stopSec),
			"-p", "OOMPolicy=continue",
		}
		if subcmd == "supervise" {
			args = append(args, "-p", "Delegate=yes")
		}
		if tasksMax > 0 {
			args = append(args, "-p", fmt.Sprintf("TasksMax=%d", tasksMax))
		}
		if memMax := unitMemoryLimit(m); memMax > 0 {
			args = append(args,
				"-p", fmt.Sprintf("MemoryMax=%d", memMax),
				"-p", "MemorySwapMax=0")
		}
		if m.Limits.CPUs > 0 {
			args = append(args, "-p", fmt.Sprintf("CPUQuota=%d%%", m.Limits.CPUs*100))
		}
		args = append(args, exe, subcmd, m.ID)
		from = logFileSize(logPath)
		cmdTimeout := effectiveLaunchTimeout(timeout)
		cmdCtx, cmdCancel := launchCommandContext(ctx, cmdTimeout)
		cmd := exec.CommandContext(cmdCtx, "systemd-run", args...)
		cmd.WaitDelay = 5 * time.Second
		out := newCappedBuffer(64<<10, nil)
		cmd.Stdout, cmd.Stderr = out, out
		runErr := cmd.Run()
		cmdErr := cmdCtx.Err()
		cmdCancel()
		if runErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(cmdErr, context.DeadlineExceeded) {
				return fmt.Errorf("systemd-run timed out after %s: %w", cmdTimeout, cmdErr)
			}
			return fmt.Errorf("systemd-run: %w: %s", runErr, strings.TrimSpace(out.String()))
		}
		m.Run.Unit = unit
	} else {
		if err := ctx.Err(); err != nil {
			return err
		}
		// No systemd user manager: start the process in its own session, detached.
		devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		if err != nil {
			return fmt.Errorf("start the %s: %w", subcmd, err)
		}
		defer devnull.Close()
		cmd := exec.CommandContext(context.WithoutCancel(ctx), exe, subcmd, m.ID)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, devnull, devnull
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		from = logFileSize(logPath)
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("start the %s: %w", subcmd, err)
		}
		m.Run.HolderPID = cmd.Process.Pid
		_ = cmd.Process.Release()
	}
	return waitSocketLogContext(ctx, m.ID, logPath, from, timeout)
}

// unitMemoryLimit returns the systemd unit MemoryMax for m, sharing
// sandboxDeclaredMemory with host admission so Nitro normalization, microVM
// VMM overhead, and m.Limits.Declared never drift (isolation spec 20.10).
func unitMemoryLimit(m *Manifest) int64 {
	if m == nil || (m.Limits.Declared <= 0 && m.Limits.MemoryMax <= 0 && m.Limits.MemoryAsked <= 0) {
		return 0
	}
	return sandboxDeclaredMemory(m)
}

// holderStarted waits until the holder of session id answers. It writes
// nothing to the session's log, which the holder owns once it runs. When the
// start fails, it reports the last line that the holder wrote after the
// offset from, never a warning of the start itself.
func holderStarted(id string, from int64, timeout time.Duration) error {
	return waitSocketLog(id, paths.HolderLog(id), from, timeout)
}

// logSize is the size of the session's holder log now.
func logSize(id string) int64 { return logFileSize(paths.HolderLog(id)) }

func logFileSize(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

func waitSocketLog(id, logPath string, from int64, timeout time.Duration) error {
	return waitSocketLogContext(context.Background(), id, logPath, from, timeout)
}

func waitSocketLogContext(ctx context.Context, id, logPath string, from int64, timeout time.Duration) error {
	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		d := net.Dialer{Timeout: 200 * time.Millisecond}
		if c, err := d.DialContext(wctx, "unix", paths.Socket(id)); err == nil {
			c.Close()
			return nil
		}
		// The holder or supervisor writes an errored status with AgentPID == 0
		// if startup failed before the agent started.
		if m, err := LoadManifest(id); err == nil && m.Status.State == StateErrored && m.Run.AgentPID == 0 {
			return erroredStartError(m, logPath, from)
		}
		select {
		case <-wctx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			b, _ := readBoundedTail(logPath, from, 64<<10)
			if len(strings.TrimSpace(string(b))) > 0 {
				lines := strings.Split(strings.TrimSpace(string(b)), "\n")
				return fmt.Errorf("the session did not start: %s", logText(lines[len(lines)-1]))
			}
			return errors.New("the session did not start in time")
		case <-ticker.C:
		}
	}
}

// logText turns a line of a holder's log into text for the user: its message
// and its error, without the time and the level. A line in another form, such
// as one an older helper wrote, comes back as it is.
func logText(line string) string {
	var msg, errText string
	for rest := line; rest != ""; {
		key, val, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		if strings.HasPrefix(val, `"`) {
			q, err := strconv.QuotedPrefix(val)
			if err != nil {
				break
			}
			rest = strings.TrimPrefix(val[len(q):], " ")
			val, _ = strconv.Unquote(q)
		} else {
			val, rest, _ = strings.Cut(val, " ")
		}
		switch key {
		case "msg":
			msg = val
		case "err":
			errText = val
		}
	}
	switch {
	case msg == "":
		return line
	case errText == "":
		return msg
	}
	return msg + ": " + errText
}
