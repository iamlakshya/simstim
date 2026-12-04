package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
)

// idleCmdTimeout bounds systemctl and sudo calls made by idle setup and check.
// Tests may shorten it.
var idleCmdTimeout = 15 * time.Second

func runIdleCmd(ctx context.Context, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, idleCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.WaitDelay = 2 * time.Second
	out := newCappedBuffer(64<<10, nil)
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	if err != nil && errors.Is(cctx.Err(), context.DeadlineExceeded) {
		return strings.TrimSpace(out.String()), fmt.Errorf("%s timed out after %s: %w", name, idleCmdTimeout, cctx.Err())
	}
	return strings.TrimSpace(out.String()), err
}

// systemdExecQuote quotes an executable path for a systemd ExecStart= line
// (systemd.syntax(7)), leaving simple paths unquoted while escaping spaces,
// quotes, backslashes, and % specifiers.
func systemdExecQuote(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", "")
	if s == "" {
		return `""`
	}
	needsQuote := false
	for i := range len(s) {
		c := s[i]
		safe := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '-' || c == ':' || c == '@' || c == '+'
		if !safe {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	b.WriteByte('"')
	for i := range len(s) {
		switch s[i] {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteByte(s[i])
		case '%':
			b.WriteString("%%")
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

func isSystemdUnitAbsent(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "not exist") || strings.Contains(low, "not found") || strings.Contains(low, "no such file")
}

// Idle stop, for VMs that a provider made: a systemd user timer runs
// `<helper> idle check` every few minutes. When no client has been connected
// and no session has been working for the idle time, the check powers the VM
// off with `sudo -n systemctl poweroff`. No daemon is added, and no
// credential is kept on the host. See decision 0013.

// IdleState is what the check remembers between runs.
type IdleState struct {
	// BootID is the boot the state belongs to; a new boot starts the count
	// again.
	BootID string `json:"boot_id"`
	// BusyAt is the last time a client was connected or a session worked.
	BusyAt time.Time `json:"busy_at"`
}

// IdleDecide is the check's rule. From the time, the last state, this boot
// and whether anything is busy now, it returns the new state and whether to
// power off.
func IdleDecide(now time.Time, st IdleState, boot string, busy bool, after time.Duration) (IdleState, bool) {
	if busy || st.BootID != boot || st.BusyAt.IsZero() || now.Before(st.BusyAt) {
		return IdleState{BootID: boot, BusyAt: now}, false
	}
	return st, now.Sub(st.BusyAt) >= after
}

// ParseIdleStop parses a sandbox idle_stop setting: empty or "never" disables
// idle stop (returning 0, nil); otherwise it must be a duration of at least
// one minute (such as "30m" or "2h").
func ParseIdleStop(raw string) (time.Duration, error) {
	v := strings.TrimSpace(raw)
	if v == "" || v == "never" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Minute {
		return 0, fmt.Errorf("%q is not a valid idle_stop duration (use a duration of 1m or more such as 30m or 2h, or never)", raw)
	}
	return d, nil
}

// SessionIdleDecide applies IdleDecide to one walled session (isolation spec
// 6.6, P3.6). When after <= 0 (the default until P3.8, question 9), it never
// triggers a stop.
func SessionIdleDecide(now, busyAt time.Time, busy bool, after time.Duration) (nextBusyAt time.Time, stop bool) {
	if after <= 0 {
		return now, false
	}
	st, shouldStop := IdleDecide(now, IdleState{BootID: "session", BusyAt: busyAt}, "session", busy, after)
	return st.BusyAt, shouldStop
}

// IdleInterval is how often the timer runs the check: a fifth of the idle
// time, between 1 and 5 minutes.
func IdleInterval(after time.Duration) time.Duration {
	return min(max(after/5, time.Minute), 5*time.Minute)
}

func idleUnit(kind string) string { return brand.Name + "-idle." + kind }

func userUnitDir() string { return unitDir() }

func idleStatePath() string { return filepath.Join(paths.StateDir(), "idle.json") }

// IdleUnits returns the text of the service and the timer for an idle time.
func IdleUnits(helper string, after time.Duration) (service, timer string) {
	service = fmt.Sprintf(`[Unit]
Description=Power off when %[1]s has been idle for %[2]s

[Service]
Type=oneshot
ExecStart=%[3]s idle check --after %[2]s
`, brand.DisplayName, after, systemdExecQuote(helper))
	iv := IdleInterval(after)
	timer = fmt.Sprintf(`[Unit]
Description=Check every %[2]s whether %[1]s is idle

[Timer]
OnBootSec=%[2]s
OnUnitActiveSec=%[2]s
AccuracySec=15s

[Install]
WantedBy=timers.target
`, brand.DisplayName, iv)
	return service, timer
}

func lockIdleOp(ctx context.Context) (func(), error) {
	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		return nil, err
	}
	return acquireFlockWithContext(ctx, idleStatePath()+".lock", true, 5*time.Second,
		"another idle operation is running on this host")
}

// IdleSetup turns idle stop on with an idle time such as "30m", or off with
// "never".
func IdleSetup(after string) (string, error) {
	ctx := context.Background()
	if after == "never" {
		return disableIdleStop(ctx)
	}
	d, err := time.ParseDuration(after)
	if err != nil || d < time.Minute {
		return "", fmt.Errorf("%q is not an idle time: use a duration of a minute or more, such as 30m, or never", after)
	}
	hasSystemd, err := userManagerScopeWanted(ctx)
	if err != nil {
		return "", fmt.Errorf("check systemd user manager for idle stop: %w", err)
	}
	if !hasSystemd {
		return "", errors.New("idle stop needs a systemd user manager, and this host has none")
	}
	unlock, err := lockIdleOp(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()

	service, timer := IdleUnits(currentHelper(), d)
	unitDir := userUnitDir()
	for _, name := range []string{idleUnit("service"), idleUnit("timer")} {
		p := filepath.Join(unitDir, name)
		before := "absent"
		if exists(p) {
			before = "present"
		}
		if err := RecordFootprintContext(ctx, FootprintEntry{Kind: FootprintUnit, Target: name, Path: p, Before: before}); err != nil {
			return "", fmt.Errorf("record idle unit %s in footprint ledger: %w", name, err)
		}
	}
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		return "", fmt.Errorf("make the folder for the idle units: %w", err)
	}
	for name, text := range map[string]string{idleUnit("service"): service, idleUnit("timer"): timer} {
		// systemd warns about a unit file that others cannot read; its text is public through systemd anyway.
		if err := writeFileAtomicSync(filepath.Join(unitDir, name), []byte(text), 0o644, true, false); err != nil {
			return "", fmt.Errorf("write the idle unit %s: %w", name, err)
		}
	}
	if err := os.Remove(idleStatePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("reset idle state: %w", err)
	}
	if out, err := runIdleCmd(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
		return "", fmt.Errorf("systemctl daemon-reload: %w: %s", err, out)
	}
	if out, err := runIdleCmd(ctx, "systemctl", "--user", "enable", "--now", idleUnit("timer")); err != nil {
		return "", fmt.Errorf("enable the idle timer: %w: %s", err, out)
	}
	switch perm, detail := probePowerOffPermission(ctx); perm {
	case powerOffAllowed:
		return fmt.Sprintf("powers off after %s with no client connected and no session working", d), nil
	case powerOffRefused:
		return fmt.Sprintf("idle stop is set to %s, but it cannot run `sudo -n systemctl poweroff` without a password", d), nil
	default:
		return fmt.Sprintf("idle stop is set to %s, but could not check `sudo -n systemctl poweroff` permission: %s", d, detail), nil
	}
}

func disableIdleStop(ctx context.Context) (string, error) {
	hasSystemd, err := userManagerScopeWanted(ctx)
	if err != nil {
		return "", fmt.Errorf("check systemd user manager to disable idle stop: %w", err)
	}
	unlock, err := lockIdleOp(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()

	unitDir := userUnitDir()
	timerPath := filepath.Join(unitDir, idleUnit("timer"))
	servicePath := filepath.Join(unitDir, idleUnit("service"))
	timerPresent := exists(timerPath)
	if hasSystemd {
		if out, err := runIdleCmd(ctx, "systemctl", "--user", "disable", "--now", idleUnit("timer")); err != nil {
			if timerPresent || !isSystemdUnitAbsent(out) {
				return "", fmt.Errorf("disable the idle timer: %w: %s", err, out)
			}
		}
	}
	for _, p := range []string{timerPath, servicePath} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("remove idle unit %s: %w", filepath.Base(p), err)
		}
	}
	if err := os.Remove(idleStatePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("remove idle state: %w", err)
	}
	if hasSystemd {
		if out, err := runIdleCmd(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
			return "", fmt.Errorf("systemctl daemon-reload: %w: %s", err, out)
		}
	}
	return "idle stop is off", nil
}

// idleAfter reads the idle time from the installed service, or 0 when idle
// stop is off.
func idleAfter() time.Duration {
	b, err := os.ReadFile(filepath.Join(userUnitDir(), idleUnit("service")))
	if err != nil {
		return 0
	}
	_, rest, ok := strings.Cut(string(b), "--after ")
	if !ok {
		return 0
	}
	d, _ := time.ParseDuration(strings.TrimSpace(strings.SplitN(rest, "\n", 2)[0]))
	return d
}

type powerOffPermission int

const (
	powerOffAllowed powerOffPermission = iota
	powerOffRefused
	powerOffUnknown
)

func probePowerOffPermission(ctx context.Context) (powerOffPermission, string) {
	out, err := runIdleCmd(ctx, "sudo", "-n", "-l", "systemctl", "poweroff")
	if err == nil {
		return powerOffAllowed, ""
	}
	if errors.Is(err, exec.ErrNotFound) {
		return powerOffRefused, "sudo is not installed"
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && !errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		low := strings.ToLower(out)
		if out == "" ||
			strings.Contains(low, "password is required") ||
			strings.Contains(low, "not allowed to execute") ||
			strings.Contains(low, "may not run sudo") ||
			strings.Contains(low, "not in the sudoers") ||
			strings.Contains(low, "command not found") {
			return powerOffRefused, out
		}
	}
	if out != "" {
		return powerOffUnknown, out
	}
	return powerOffUnknown, err.Error()
}

// IdleDoctor is the doctor's line about idle stop, or nil when it is off.
func IdleDoctor() []Check {
	d := idleAfter()
	if d == 0 {
		return nil
	}
	fix := "Allow your user `sudo -n systemctl poweroff`, or turn it off with `" + brand.Name + " host set <host> idle=never`."
	switch perm, detail := probePowerOffPermission(context.Background()); perm {
	case powerOffAllowed:
		return []Check{{ID: "idle-stop", Name: "idle stop", OK: true, Detail: fmt.Sprintf("powers off after %s with no client and no working session", d)}}
	case powerOffRefused:
		return []Check{{
			ID:     "idle-stop",
			Name:   "idle stop",
			Detail: fmt.Sprintf("set to %s, but `sudo -n systemctl poweroff` is not allowed without a password, so the host never powers off", d),
			Fix:    fix,
		}}
	default:
		return []Check{{
			ID:     "idle-stop",
			Name:   "idle stop",
			Detail: fmt.Sprintf("set to %s, but could not check `sudo -n systemctl poweroff` permission: %s", d, detail),
			Fix:    fix,
		}}
	}
}

// IdleCheck runs the check once, at now.
func IdleCheck(after time.Duration, now time.Time) (string, error) {
	unlock, err := lockIdleOp(context.Background())
	if err != nil {
		return "", err
	}
	statePath := idleStatePath()
	var st IdleState
	b, err := os.ReadFile(statePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			unlock()
			return "", fmt.Errorf("read idle state: %w", err)
		}
	} else if len(strings.TrimSpace(string(b))) > 0 {
		if err := json.Unmarshal(b, &st); err != nil {
			unlock()
			return "", fmt.Errorf("parse idle state %s: %w", statePath, err)
		}
	}
	clients, cerr := clientsConnected()
	working, werr := anySessionWorking()
	if cerr != nil || werr != nil {
		unlock()
		return "", fmt.Errorf("cannot verify host activity; refusing idle poweroff: %w", errors.Join(cerr, werr))
	}
	next, off := IdleDecide(now, st, BootID(), clients > 0 || working, after)
	encoded, err := json.Marshal(next)
	if err != nil {
		unlock()
		return "", fmt.Errorf("encode idle state: %w", err)
	}
	if err := writeFileAtomicSync(statePath, encoded, 0o600, true, false); err != nil {
		unlock()
		return "", fmt.Errorf("write idle state: %w", err)
	}
	unlock()
	if !off {
		return fmt.Sprintf("busy %s ago (clients %d, working %v); powers off after %s", now.Sub(next.BusyAt).Round(time.Second), clients, working, after), nil
	}
	out, err := runIdleCmd(context.Background(), "sudo", "-n", "systemctl", "poweroff")
	if err != nil {
		return "", fmt.Errorf("idle for %s, but could not power off: %w: %s", after, err, out)
	}
	return fmt.Sprintf("idle for %s: powering off", after), nil
}

// anySessionWorking reports whether a live session is starting or working.
// It scans SessionsDir directly and returns an error if the directory or any
// existing session manifest cannot be read so IdleCheck never mistakes an
// inspection failure for an idle host.
func anySessionWorking() (bool, error) {
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("read sessions directory: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() || !validID(e.Name()) {
			continue
		}
		m, lerr := LoadManifest(e.Name())
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			return false, fmt.Errorf("read session %s manifest: %w", e.Name(), lerr)
		}
		info := infoFrom(m, alive(e.Name()))
		if info.Alive && (info.State == api.StateWorking || info.State == api.StateStarting) {
			return true, nil
		}
	}
	return false, nil
}

// clientsConnected counts this user's running bridges and raw attaches:
// each is one connected client. Returns an error when procRoot cannot be read.
func clientsConnected() (int, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", procRoot, err)
	}
	wantUID := os.Getuid()
	n := 0
	for _, e := range entries {
		if e.Name()[0] < '0' || e.Name()[0] > '9' {
			continue
		}
		pdir := filepath.Join(procRoot, e.Name())
		if !procDirOwnedByUID(pdir, wantUID) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(pdir, "cmdline"))
		if err != nil {
			continue
		}
		if isClientCmdline(b) {
			n++
		}
	}
	return n, nil
}

func procDirOwnedByUID(pdir string, uid int) bool {
	st, err := os.Stat(pdir)
	if err != nil {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(sys.Uid) == uid
}

// isClientCmdline reports whether a /proc cmdline is the helper's bridge or
// raw attach.
func isClientCmdline(b []byte) bool {
	argv := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	return len(argv) >= 2 && filepath.Base(argv[0]) == brand.HostBinary && (argv[1] == "bridge" || argv[1] == "attach")
}
