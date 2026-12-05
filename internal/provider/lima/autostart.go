package lima

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
)

// Autostart modes for a local Lima VM on macOS (via `limactl autostart`).
const (
	AutostartBoot  = "boot"
	AutostartLogin = "login"
	AutostartOff   = "off"
	// AutostartName is the host doctor check name for Lima autostart.
	AutostartName = "autostart"
)

// Test hooks for launchd plist locations, sudo availability and SSH readiness.
var (
	daemonPlistDir  = func() string { return "/Library/LaunchDaemons" }
	agentPlistDir   = defaultAgentPlistDir
	sudoAvailable   = checkSudoNonInteractive
	bootWaitTimeout = 2 * time.Minute
	bootWaitPoll    = time.Second
	sshProbeTimeout = 2 * time.Second
	probeSSHReady   = probeSSH
)

func defaultAgentPlistDir() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locate home directory for LaunchAgents: %w", err)
	}
	if h == "" {
		return "", errors.New("locate home directory for LaunchAgents: empty home path")
	}
	return filepath.Join(h, "Library", "LaunchAgents"), nil
}

// ValidAutostart reports whether mode is a valid --autostart value.
func ValidAutostart(mode string) bool {
	switch mode {
	case "", AutostartBoot, AutostartLogin, AutostartOff:
		return true
	default:
		return false
	}
}

func daemonPlistPath(inst string) string {
	return filepath.Join(daemonPlistDir(), "io.lima-vm.daemon."+inst+".plist")
}

func agentPlistPath(inst string) (string, error) {
	dir, err := agentPlistDir()
	if err != nil {
		return "", err
	}
	if dir == "" {
		return "", errors.New("LaunchAgents directory path is empty")
	}
	return filepath.Join(dir, "io.lima-vm.autostart."+inst+".plist"), nil
}

// AutostartState returns the launchd autostart state for inst on macOS:
// "boot", "login", or "off". Non-ENOENT filesystem or home-directory errors
// are returned instead of being masked as "off".
func AutostartState(inst string) (string, error) {
	dp := daemonPlistPath(inst)
	if _, err := os.Stat(dp); err == nil {
		return AutostartBoot, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("check launchd daemon plist %s: %w", dp, err)
	}
	ap, err := agentPlistPath(inst)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(ap); err == nil {
		return AutostartLogin, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("check launchd agent plist %s: %w", ap, err)
	}
	return AutostartOff, nil
}

// EnableAutostart registers inst with `limactl autostart enable`, never
// writing a launchd plist itself. It returns the enabled mode ("boot" or
// "login"). When mode is "boot" and input is off without passwordless sudo,
// an implicit default falls back to "login" and prints the boot command.
func EnableAutostart(ctx context.Context, out io.Writer, inst, mode string, explicit, interactive bool) (string, error) {
	if out == nil {
		out = io.Discard
	}
	if goos != "darwin" || mode == "" || mode == AutostartOff {
		return "", nil
	}
	bin := limaCommand()
	if mode == AutostartBoot {
		canSudo := interactive || sudoAvailable(ctx)
		if !canSudo {
			bootCmd := fmt.Sprintf("%s autostart enable --condition=boot --keep-alive %s", client.ShellQuote(bin), client.ShellQuote(inst))
			if explicit {
				return "", &client.UserError{
					Msg:  "enabling start at boot needs sudo, and input is off",
					Hint: fmt.Sprintf("Run %s in a terminal, or pass --autostart=login.", bootCmd),
					Code: "autostart_sudo",
				}
			}
			fmt.Fprintf(out, "  ! start at boot needs sudo; enabling start at login instead.\n")
			fmt.Fprintf(out, "    To start at boot before login, run: %s\n", bootCmd)
			mode = AutostartLogin
		}
	}

	if mode == AutostartBoot {
		// `limactl autostart enable --condition=boot` runs `launchctl bootstrap
		// system`, which starts the VM immediately under launchd. Stop the VM
		// first so the daemon starts it cleanly without racing the current hostagent.
		if _, err := provider.Exec(ctx, install, bin, "stop", inst); err != nil {
			return "", fmt.Errorf("stop %s before enabling boot autostart: %w", inst, err)
		}
		fmt.Fprintf(out, "  Enabling start at boot: %s autostart enable --condition=boot --keep-alive %s\n", bin, inst)
		if err := runAutostart(ctx, out, bin, interactive, "autostart", "enable", "--condition=boot", "--keep-alive", inst); err != nil {
			bootCmd := fmt.Sprintf("%s autostart enable --condition=boot --keep-alive %s", client.ShellQuote(bin), client.ShellQuote(inst))
			return "", &client.UserError{
				Msg:  fmt.Sprintf("could not enable start at boot for %s: %v", inst, err),
				Hint: fmt.Sprintf("Run %s in a terminal, or use --autostart=login.", bootCmd),
				Code: "lima_autostart",
			}
		}
		fmt.Fprintf(out, "  Waiting for %s SSH…\n", inst)
		if _, err := waitReady(ctx, inst, "after enabling autostart"); err != nil {
			return "", err
		}
		fmt.Fprintf(out, "  ✓ autostart: starts at boot (LaunchDaemon via limactl autostart)\n")
		return AutostartBoot, nil
	}

	fmt.Fprintf(out, "  Enabling start at login: %s autostart enable --condition=login --keep-alive %s\n", bin, inst)
	if _, err := provider.Exec(ctx, install, bin, "autostart", "enable", "--condition=login", "--keep-alive", inst); err != nil {
		return "", &client.UserError{
			Msg:  fmt.Sprintf("could not enable autostart for %s: %v", inst, err),
			Hint: fmt.Sprintf("Run %s autostart enable --condition=login --keep-alive %s.", client.ShellQuote(bin), client.ShellQuote(inst)),
			Code: "lima_autostart",
		}
	}
	if _, err := waitReady(ctx, inst, "after enabling autostart"); err != nil {
		return "", err
	}
	fmt.Fprintf(out, "  ✓ autostart: starts at login (LaunchAgent via limactl autostart)\n")
	return AutostartLogin, nil
}

// DisableAutostart unregisters any launchd autostart entry for inst before
// deleting the VM.
func DisableAutostart(ctx context.Context, inst string) error {
	if goos != "darwin" {
		return nil
	}
	bin := limaCommand()
	st, err := AutostartState(inst)
	if err != nil {
		return &client.UserError{
			Msg:  fmt.Sprintf("could not check autostart state for %s: %v", inst, err),
			Hint: fmt.Sprintf("Check permissions on /Library/LaunchDaemons and ~/Library/LaunchAgents, or run %s autostart disable %s.", client.ShellQuote(bin), client.ShellQuote(inst)),
			Code: "lima_autostart",
		}
	}
	if st == AutostartOff {
		return nil
	}
	interactive := st == AutostartBoot && client.InputAllowed(ctx) && client.StreamsFrom(ctx).Interactive
	if st == AutostartBoot && !interactive && !sudoAvailable(ctx) {
		return &client.UserError{
			Msg:  fmt.Sprintf("disabling start at boot for %s needs sudo, and input is off", inst),
			Hint: fmt.Sprintf("Run %s autostart disable %s in a terminal, then destroy the host again.", client.ShellQuote(bin), client.ShellQuote(inst)),
			Code: "autostart_sudo",
		}
	}
	if err := runAutostart(ctx, nil, bin, interactive, "autostart", "disable", inst); err != nil {
		return &client.UserError{
			Msg:  fmt.Sprintf("could not disable autostart for %s: %v", inst, err),
			Hint: fmt.Sprintf("Run %s autostart disable %s, then destroy the host again.", client.ShellQuote(bin), client.ShellQuote(inst)),
			Code: "lima_autostart",
		}
	}
	return nil
}

// AutostartCheck returns a host doctor check for Lima autostart on macOS when
// the host is configured for autostart or has a launchd plist registered.
func AutostartCheck(_ context.Context, h client.Host) (api.Check, bool) {
	if goos != "darwin" || h.Machine == nil {
		return api.Check{}, false
	}
	want := h.Machine.Autostart
	state, err := AutostartState(h.Machine.ID)
	if err != nil {
		return api.Check{
			ID:     "autostart",
			Name:   AutostartName,
			Detail: fmt.Sprintf("could not check autostart state for %s: %v", h.Name, err),
			Fix:    "Check permissions on /Library/LaunchDaemons and ~/Library/LaunchAgents.",
		}, true
	}
	if (want == "" || want == AutostartOff) && state == AutostartOff {
		return api.Check{}, false
	}
	bin := client.ShellQuote(limaCommand())
	inst := client.ShellQuote(h.Machine.ID)
	c := api.Check{ID: "autostart", Name: AutostartName}
	if want == AutostartOff {
		c.Detail = fmt.Sprintf("%s still has %s autostart enabled", h.Name, state)
		c.Fix = fmt.Sprintf("Run %s autostart disable %s.", bin, inst)
		return c, true
	}
	switch state {
	case AutostartBoot:
		c.OK = true
		c.Detail = h.Name + " starts at boot (LaunchDaemon via limactl autostart)"
	case AutostartLogin:
		if want == AutostartBoot {
			c.Detail = h.Name + " starts at login, not at boot"
			c.Fix = fmt.Sprintf("Run %s autostart enable --condition=boot --keep-alive %s.", bin, inst)
		} else {
			c.OK = true
			c.Detail = h.Name + " starts at login (LaunchAgent via limactl autostart)"
		}
	default:
		cond := want
		if cond == "" {
			cond = AutostartBoot
		}
		c.Detail = h.Name + " is not registered with limactl autostart"
		c.Fix = fmt.Sprintf("Run %s autostart enable --condition=%s --keep-alive %s.", bin, client.ShellQuote(cond), inst)
	}
	return c, true
}

const subprocessWaitDelay = 2 * time.Second

func runAutostart(ctx context.Context, out io.Writer, bin string, interactive bool, args ...string) error {
	if !interactive {
		_, err := provider.Exec(ctx, install, bin, args...)
		return err
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return &client.UserError{Msg: bin + " is not installed, or not on your PATH", Hint: install, Code: "tool_missing"}
	}
	st := client.StreamsFrom(ctx)
	errOut := st.Err
	if errOut == io.Discard && out != nil {
		errOut = out
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = st.In
	cmd.Stdout = errOut
	cmd.Stderr = errOut
	cmd.WaitDelay = subprocessWaitDelay
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s %s: %w", bin, args[0], ctx.Err())
		}
		return fmt.Errorf("%s %s: %w", bin, args[0], err)
	}
	return nil
}

func waitReady(ctx context.Context, inst, after string) (*instance, error) {
	wctx, cancel := context.WithTimeout(ctx, bootWaitTimeout)
	defer cancel()
	var (
		sawRunning bool
		lastErr    error
	)
	for {
		in, err := find(wctx, inst)
		if err == nil && in != nil && state(in.Status) == client.MachineRunning {
			sawRunning = true
			switch {
			case in.SSHConfigFile == "":
				lastErr = errors.New("no SSH config reported yet")
			case in.SSHLocalPort <= 0:
				lastErr = errors.New("no SSH port reported yet")
			case !sshConfigPortMatch(in.SSHConfigFile, in.SSHLocalPort):
				lastErr = fmt.Errorf("SSH config does not list port %d yet", in.SSHLocalPort)
			default:
				if perr := probeSSHReady(wctx, in.SSHAddress, in.SSHLocalPort); perr == nil {
					return in, nil
				} else if lastErr == nil || !errors.Is(perr, context.DeadlineExceeded) {
					lastErr = perr
				}
			}
		}
		if wctx.Err() != nil {
			return nil, waitReadyTimeoutErr(ctx, inst, after, sawRunning, lastErr)
		}
		timer := time.NewTimer(bootWaitPoll)
		select {
		case <-wctx.Done():
			timer.Stop()
			return nil, waitReadyTimeoutErr(ctx, inst, after, sawRunning, lastErr)
		case <-timer.C:
		}
	}
}

func waitReadyTimeoutErr(ctx context.Context, inst, after string, sawRunning bool, lastErr error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("wait for %s to start: %w", inst, ctx.Err())
	}
	suffix := ""
	if after != "" {
		suffix = " " + after
	}
	msg := inst + " did not come back up" + suffix
	if sawRunning {
		msg = inst + " did not answer on SSH" + suffix
		if lastErr != nil {
			msg = fmt.Sprintf("%s (%v)", msg, lastErr)
		}
	}
	return &client.UserError{
		Msg:  msg,
		Hint: fmt.Sprintf("Run %s list to check the VM state, then try again.", quotedLimaCommand()),
		Code: "lima_autostart",
	}
}

// probeSSH dials Lima's forwarded SSH port and waits for sshd's "SSH-" banner.
// Checking the banner (not just TCP connect) proves guest sshd is accepting
// connections, not only that Lima's hostagent is listening on loopback.
func probeSSH(ctx context.Context, addr string, port int) error {
	if addr == "" {
		addr = "127.0.0.1"
	}
	if port <= 0 {
		return errors.New("no SSH port reported yet")
	}
	pctx, cancel := context.WithTimeout(ctx, sshProbeTimeout)
	defer cancel()
	d := &net.Dialer{Timeout: sshProbeTimeout}
	conn, err := d.DialContext(pctx, "tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("dial SSH: %w", err)
	}
	defer conn.Close()
	if deadline, ok := pctx.Deadline(); ok {
		_ = conn.SetReadDeadline(deadline)
	}
	stop := context.AfterFunc(pctx, func() { _ = conn.Close() })
	defer stop()
	var banner [4]byte
	if _, err := io.ReadFull(conn, banner[:]); err != nil {
		return fmt.Errorf("read SSH banner: %w", err)
	}
	if string(banner[:]) != "SSH-" {
		return fmt.Errorf("unexpected banner %q on SSH port %d", string(banner[:]), port)
	}
	return nil
}

// sshConfigPortMatch reports whether cfgPath is either not yet on disk or
// already names port in a Port directive. If Lima reports a new SSHLocalPort
// before rewriting ssh.config, waitReady keeps polling until ssh.config matches.
func sshConfigPortMatch(cfgPath string, port int) bool {
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return false
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sawPort := false
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && strings.EqualFold(fields[0], "Port") {
			sawPort = true
			if p, err := strconv.Atoi(fields[1]); err == nil && p == port {
				return true
			}
		}
	}
	return !sawPort
}

func checkSudoNonInteractive(ctx context.Context) bool {
	if _, err := exec.LookPath("sudo"); err != nil {
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "sudo", "-n", "true")
	cmd.WaitDelay = subprocessWaitDelay
	err := cmd.Run()
	return err == nil && !errors.Is(cctx.Err(), context.DeadlineExceeded)
}
