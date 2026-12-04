package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	notifyServiceCmdTimeout  = 15 * time.Second
	notifyServiceLockTimeout = 30 * time.Second
)

// NotifyServiceConfig controls installation and removal of the login service
// (`launchd` LaunchAgent on macOS, `systemd --user` unit on Linux) that runs
// `events --follow --notify` at login.
type NotifyServiceConfig struct {
	Store        *Store
	ExePath      string
	Target       string
	MinTurn      time.Duration
	MinTurnSet   bool
	PresenceFile string
	HomeDir      string
	ConfigDir    string
	StateDir     string
	UID          int
	GOOS         string
	PathEnv      string
	Run          func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// NotifyServiceResult describes the installed or removed login service.
type NotifyServiceResult struct {
	Manager string
	Unit    string
	Path    string
	Removed bool
}

// NotifyServiceLabel returns the platform service label/unit name for goos.
func NotifyServiceLabel(goos string) string {
	if goos == "darwin" {
		return "io.github.iamlakshya." + brand.Name + ".notify"
	}
	return brand.Name + "-notify.service"
}

// NotifyServicePath returns the launchd plist or systemd user unit path.
func NotifyServicePath(cfg NotifyServiceConfig) (string, error) {
	goos := cfg.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	home := cfg.HomeDir
	if home == "" && cfg.Store != nil {
		home = cfg.Store.HomeDir()
	}
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("find home folder: %w", err)
		}
	}
	switch goos {
	case "darwin":
		return filepath.Join(home, "Library", "LaunchAgents", NotifyServiceLabel("darwin")+".plist"), nil
	case "linux":
		base := cfg.ConfigDir
		if base == "" {
			if xdg := cfg.Store.Getenv("XDG_CONFIG_HOME"); xdg != "" && filepath.IsAbs(xdg) {
				base = xdg
			} else {
				base = filepath.Join(home, ".config")
			}
		}
		return filepath.Join(base, "systemd", "user", NotifyServiceLabel("linux")), nil
	default:
		return "", &UserError{
			Msg:  "installing a login notification service is not supported on " + goos,
			Hint: "Run `" + brand.Name + " events --follow --notify` directly, or use host alerts (" + brand.Name + " host alerts).",
			Code: "unsupported_os",
		}
	}
}

// InstallNotifyService writes and enables the login notification service.
func InstallNotifyService(ctx context.Context, cfg NotifyServiceConfig) (NotifyServiceResult, error) {
	if cfg.Store == nil {
		cfg.Store = storeFromContext(ctx)
	}
	goos := cfg.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	cfg.GOOS = goos
	run := cfg.Run
	if run == nil {
		run = runServiceCmd
	}
	path, err := NotifyServicePath(cfg)
	if err != nil {
		return NotifyServiceResult{}, err
	}
	unlock, err := lockNotifyService(ctx, cfg, "install the login notification service")
	if err != nil {
		return NotifyServiceResult{}, err
	}
	defer unlock()
	switch goos {
	case "darwin":
		return installLaunchdNotify(ctx, cfg, path, run)
	case "linux":
		return installSystemdNotify(ctx, cfg, path, run)
	default:
		return NotifyServiceResult{}, &UserError{
			Msg:  "installing a login notification service is not supported on " + goos,
			Hint: "Run `" + brand.Name + " events --follow --notify` directly.",
			Code: "unsupported_os",
		}
	}
}

// UninstallNotifyService disables and removes the login notification service.
func UninstallNotifyService(ctx context.Context, cfg NotifyServiceConfig) (NotifyServiceResult, error) {
	if cfg.Store == nil {
		cfg.Store = storeFromContext(ctx)
	}
	goos := cfg.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	cfg.GOOS = goos
	run := cfg.Run
	if run == nil {
		run = runServiceCmd
	}
	path, err := NotifyServicePath(cfg)
	if err != nil {
		return NotifyServiceResult{}, err
	}
	unlock, err := lockNotifyService(ctx, cfg, "remove the login notification service")
	if err != nil {
		return NotifyServiceResult{}, err
	}
	defer unlock()
	switch goos {
	case "darwin":
		return uninstallLaunchdNotify(ctx, cfg, path, run)
	case "linux":
		return uninstallSystemdNotify(ctx, path, run)
	default:
		return NotifyServiceResult{}, &UserError{
			Msg:  "removing a login notification service is not supported on " + goos,
			Hint: "Only macOS (launchd) and Linux (systemd --user) login services are managed.",
			Code: "unsupported_os",
		}
	}
}

func installLaunchdNotify(ctx context.Context, cfg NotifyServiceConfig, path string, run func(context.Context, string, ...string) ([]byte, error)) (NotifyServiceResult, error) {
	data, err := RenderLaunchdPlist(cfg)
	if err != nil {
		return NotifyServiceResult{}, err
	}
	stateDir := cfg.StateDir
	if stateDir == "" {
		stateDir = cfg.Store.StateDir()
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return NotifyServiceResult{}, serviceWriteErr(stateDir, err)
	}
	if err := writeServiceFileAtomic(ctx, path, data, 0o600); err != nil {
		return NotifyServiceResult{}, err
	}
	domain := launchdDomain(cfg.UID)
	enableHint := fmt.Sprintf("Run `launchctl bootstrap %s %s` from your login session.", domain, ShellQuote(path))
	if _, err := run(ctx, "launchctl", "bootout", domain, path); err != nil {
		if cerr := notifyServiceCancelErr(ctx, err, fmt.Sprintf("cancelled after writing %s; the login service may not be enabled", path), enableHint); cerr != nil {
			return NotifyServiceResult{}, cerr
		}
	}
	if out, err := run(ctx, "launchctl", "bootstrap", domain, path); err != nil {
		if cerr := notifyServiceCancelErr(ctx, err, fmt.Sprintf("cancelled after writing %s; the login service may not be enabled", path), enableHint); cerr != nil {
			return NotifyServiceResult{}, cerr
		}
		return NotifyServiceResult{}, &UserError{
			Msg:  fmt.Sprintf("wrote %s, but launchctl bootstrap failed: %s", path, serviceCmdDetail(out, err)),
			Hint: enableHint,
			Code: "service_enable_failed",
		}
	}
	return NotifyServiceResult{Manager: "launchd", Unit: NotifyServiceLabel("darwin"), Path: path}, nil
}

func uninstallLaunchdNotify(ctx context.Context, cfg NotifyServiceConfig, path string, run func(context.Context, string, ...string) ([]byte, error)) (NotifyServiceResult, error) {
	domain := launchdDomain(cfg.UID)
	unit := NotifyServiceLabel("darwin")
	removeHint := fmt.Sprintf("Run `launchctl bootout %s %s` from your login session, then try again.", domain, ShellQuote(path))
	if out, err := run(ctx, "launchctl", "bootout", domain, path); err != nil {
		if cerr := notifyServiceCancelErr(ctx, err, fmt.Sprintf("cancelled while stopping %s; %s was not removed", unit, path), removeHint); cerr != nil {
			return NotifyServiceResult{}, cerr
		}
		if !isLaunchdServiceAbsent(out, err) {
			return NotifyServiceResult{}, &UserError{
				Msg:  fmt.Sprintf("could not stop %s: %s", unit, serviceCmdDetail(out, err)),
				Hint: removeHint,
				Code: "service_remove_failed",
			}
		}
	}
	removed, err := removeServiceFile(path)
	if err != nil {
		return NotifyServiceResult{}, err
	}
	return NotifyServiceResult{Manager: "launchd", Unit: unit, Path: path, Removed: removed}, nil
}

func installSystemdNotify(ctx context.Context, cfg NotifyServiceConfig, path string, run func(context.Context, string, ...string) ([]byte, error)) (NotifyServiceResult, error) {
	data, err := RenderSystemdUnit(cfg)
	if err != nil {
		return NotifyServiceResult{}, err
	}
	if err := writeServiceFileAtomic(ctx, path, data, 0o644); err != nil {
		return NotifyServiceResult{}, err
	}
	unit := NotifyServiceLabel("linux")
	reloadHint := fmt.Sprintf("Run `systemctl --user daemon-reload && systemctl --user enable --now %s` from your desktop login session.", unit)
	if out, err := run(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
		if cerr := notifyServiceCancelErr(ctx, err, fmt.Sprintf("cancelled after writing %s; the login service may not be enabled", path), reloadHint); cerr != nil {
			return NotifyServiceResult{}, cerr
		}
		return NotifyServiceResult{}, &UserError{
			Msg:  fmt.Sprintf("wrote %s, but systemctl --user daemon-reload failed: %s", path, serviceCmdDetail(out, err)),
			Hint: reloadHint,
			Code: "service_enable_failed",
		}
	}
	enableHint := fmt.Sprintf("Run `systemctl --user enable --now %s` from your desktop login session.", unit)
	if out, err := run(ctx, "systemctl", "--user", "enable", "--now", unit); err != nil {
		if cerr := notifyServiceCancelErr(ctx, err, fmt.Sprintf("cancelled after writing %s; the login service may not be enabled", path), enableHint); cerr != nil {
			return NotifyServiceResult{}, cerr
		}
		return NotifyServiceResult{}, &UserError{
			Msg:  fmt.Sprintf("wrote %s, but systemctl --user enable --now %s failed: %s", path, unit, serviceCmdDetail(out, err)),
			Hint: enableHint,
			Code: "service_enable_failed",
		}
	}
	return NotifyServiceResult{Manager: "systemd", Unit: unit, Path: path}, nil
}

func uninstallSystemdNotify(ctx context.Context, path string, run func(context.Context, string, ...string) ([]byte, error)) (NotifyServiceResult, error) {
	unit := NotifyServiceLabel("linux")
	removeHint := fmt.Sprintf("Run `systemctl --user disable --now %s` from your desktop login session, then try again.", unit)
	if out, err := run(ctx, "systemctl", "--user", "disable", "--now", unit); err != nil {
		if cerr := notifyServiceCancelErr(ctx, err, fmt.Sprintf("cancelled while stopping %s; %s was not removed", unit, path), removeHint); cerr != nil {
			return NotifyServiceResult{}, cerr
		}
		if !isSystemdUnitAbsent(out, err) {
			return NotifyServiceResult{}, &UserError{
				Msg:  fmt.Sprintf("could not stop %s: %s", unit, serviceCmdDetail(out, err)),
				Hint: removeHint,
				Code: "service_remove_failed",
			}
		}
	}
	removed, err := removeServiceFile(path)
	if err != nil {
		return NotifyServiceResult{}, err
	}
	if out, err := run(ctx, "systemctl", "--user", "daemon-reload"); err != nil && removed {
		DebugLog().Warn("systemctl --user daemon-reload failed after uninstall", "unit", unit, "detail", serviceCmdDetail(out, err))
	}
	return NotifyServiceResult{Manager: "systemd", Unit: unit, Path: path, Removed: removed}, nil
}

func lockNotifyService(ctx context.Context, cfg NotifyServiceConfig, what string) (func(), error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, stoppedBefore(what, err)
		}
	}
	dir := notifyServiceLockDir(cfg)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, serviceWriteErr(dir, err)
	}
	unlock, err := lockPathContext(ctx, filepath.Join(dir, "notify-service.lock"), notifyServiceLockTimeout, true)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, stoppedBefore(what, err)
		}
		return nil, fmt.Errorf("lock login notification service: %w", err)
	}
	return unlock, nil
}

func notifyServiceLockDir(cfg NotifyServiceConfig) string {
	if cfg.StateDir != "" {
		return cfg.StateDir
	}
	if cfg.Store != nil && cfg.HomeDir == "" {
		return cfg.Store.StateDir()
	}
	if cfg.HomeDir != "" {
		return filepath.Join(cfg.HomeDir, ".local", "state", brand.Name)
	}
	return DefaultStore().StateDir()
}

func notifyServiceCancelErr(ctx context.Context, err error, msg, hint string) error {
	var cause error
	switch {
	case errors.Is(err, context.Canceled):
		cause = err
	case ctx != nil && errors.Is(ctx.Err(), context.Canceled):
		cause = ctx.Err()
	default:
		return nil
	}
	return &StoppedError{
		UserError: &UserError{Msg: msg, Hint: hint, Code: "cancelled", Kind: KindCancelled},
		Err:       cause,
	}
}

func isSystemdUnitAbsent(out []byte, err error) bool {
	msg := strings.ToLower(string(out) + " " + err.Error())
	for _, needle := range []string{
		"does not exist",
		"not-found",
		"no such file",
		"not loaded",
		"could not be found",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func isLaunchdServiceAbsent(out []byte, err error) bool {
	msg := strings.ToLower(string(out) + " " + err.Error())
	for _, needle := range []string{
		"could not find service",
		"no such process",
		"not loaded",
		"no such file",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func launchdDomain(uid int) string {
	if uid <= 0 {
		uid = os.Getuid()
	}
	return "gui/" + strconv.Itoa(uid)
}

func writeServiceFileAtomic(ctx context.Context, path string, data []byte, mode os.FileMode) error {
	if err := writeAtomicFileMode(ctx, path, data, mode); err != nil {
		if ctx != nil && ctx.Err() != nil {
			return stoppedBefore("write login service", ctx.Err())
		}
		return serviceWriteErr(filepath.Dir(path), err)
	}
	return nil
}

func removeServiceFile(path string) (bool, error) {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, &UserError{
			Msg:  fmt.Sprintf("cannot remove %s: %v", path, err),
			Hint: fmt.Sprintf("Remove %s and try again.", path),
			Code: "service_remove_failed",
		}
	}
	return true, nil
}

func serviceWriteErr(dir string, err error) error {
	return &UserError{
		Msg:  fmt.Sprintf("cannot write login service in %s: %v", dir, err),
		Hint: fmt.Sprintf("Make %s writable and try again.", dir),
		Code: "service_write_failed",
	}
}

func serviceCmdDetail(out []byte, err error) string {
	if s := CleanLine(string(out)); s != "" {
		return s
	}
	return CleanLine(err.Error())
}

func runServiceCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, notifyServiceCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.WaitDelay = 2 * time.Second
	out, err := runBoundedCombinedOutput(cmd, maxLocalCmdOutputBytes)
	if err != nil {
		return out, fmt.Errorf("run %s: %w", name, err)
	}
	return out, nil
}
