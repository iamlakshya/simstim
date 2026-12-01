package client

import (
	"bytes"
	"context"
	"encoding/xml"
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

const notifyServiceCmdTimeout = 15 * time.Second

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

func notifyServiceArgs(cfg NotifyServiceConfig) ([]string, error) {
	exe := strings.TrimSpace(cfg.ExePath)
	if exe == "" {
		var err error
		exe, err = os.Executable()
		if err != nil {
			return nil, fmt.Errorf("find %s binary path: %w", brand.Name, err)
		}
	}
	args := []string{exe, "events", "--follow", "--notify"}
	if cfg.MinTurnSet {
		args = append(args, "--min-turn", cfg.MinTurn.String())
	}
	if p := strings.TrimSpace(cfg.PresenceFile); p != "" {
		args = append(args, "--presence-file", p)
	}
	if t := strings.TrimSpace(cfg.Target); t != "" {
		args = append(args, t)
	}
	return args, nil
}

// RenderLaunchdPlist builds the macOS LaunchAgent plist for `events --follow --notify`.
func RenderLaunchdPlist(cfg NotifyServiceConfig) ([]byte, error) {
	args, err := notifyServiceArgs(cfg)
	if err != nil {
		return nil, err
	}
	stateDir := cfg.StateDir
	if stateDir == "" {
		stateDir = cfg.Store.StateDir()
	}
	logPath := filepath.Join(stateDir, "notify.log")
	pathEnv := cfg.PathEnv
	if pathEnv == "" {
		pathEnv = cfg.Store.Getenv("PATH")
	}

	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	writePlistString(&b, "Label", NotifyServiceLabel("darwin"))
	b.WriteString("  <key>ProgramArguments</key>\n  <array>\n")
	for _, a := range args {
		b.WriteString("    <string>" + xmlEscape(a) + "</string>\n")
	}
	b.WriteString("  </array>\n")
	b.WriteString("  <key>RunAtLoad</key>\n  <true/>\n")
	b.WriteString("  <key>KeepAlive</key>\n  <true/>\n")
	b.WriteString("  <key>ThrottleInterval</key>\n  <integer>10</integer>\n")
	writePlistString(&b, "StandardOutPath", logPath)
	writePlistString(&b, "StandardErrorPath", logPath)
	if pathEnv != "" {
		b.WriteString("  <key>EnvironmentVariables</key>\n  <dict>\n")
		b.WriteString("    <key>PATH</key>\n    <string>" + xmlEscape(pathEnv) + "</string>\n")
		b.WriteString("  </dict>\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return []byte(b.String()), nil
}

func writePlistString(b *strings.Builder, key, val string) {
	b.WriteString("  <key>" + xmlEscape(key) + "</key>\n")
	b.WriteString("  <string>" + xmlEscape(val) + "</string>\n")
}

func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

// RenderSystemdUnit builds the Linux systemd user unit for `events --follow --notify`.
func RenderSystemdUnit(cfg NotifyServiceConfig) ([]byte, error) {
	args, err := notifyServiceArgs(cfg)
	if err != nil {
		return nil, err
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = systemdQuoteArg(a)
	}
	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=%s laptop session notifications\n", brand.DisplayName)
	b.WriteString("After=default.target network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.Join(quoted, " "))
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=5\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return []byte(b.String()), nil
}

func systemdQuoteArg(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '%':
			b.WriteString("%%")
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// InstallNotifyService writes and enables the login notification service.
func InstallNotifyService(ctx context.Context, cfg NotifyServiceConfig) (NotifyServiceResult, error) {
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
	_, _ = run(ctx, "launchctl", "bootout", domain, path)
	if out, err := run(ctx, "launchctl", "bootstrap", domain, path); err != nil {
		return NotifyServiceResult{}, &UserError{
			Msg:  fmt.Sprintf("wrote %s, but launchctl bootstrap failed: %s", path, serviceCmdDetail(out, err)),
			Hint: fmt.Sprintf("Run `launchctl bootstrap %s %s` from your login session.", domain, ShellQuote(path)),
			Code: "service_enable_failed",
		}
	}
	return NotifyServiceResult{Manager: "launchd", Unit: NotifyServiceLabel("darwin"), Path: path}, nil
}

func uninstallLaunchdNotify(ctx context.Context, cfg NotifyServiceConfig, path string, run func(context.Context, string, ...string) ([]byte, error)) (NotifyServiceResult, error) {
	domain := launchdDomain(cfg.UID)
	if out, err := run(ctx, "launchctl", "bootout", domain, path); err != nil && !isLaunchdServiceAbsent(out, err) {
		return NotifyServiceResult{}, &UserError{
			Msg:  fmt.Sprintf("could not stop %s: %s", NotifyServiceLabel("darwin"), serviceCmdDetail(out, err)),
			Hint: fmt.Sprintf("Run `launchctl bootout %s %s` from your login session, then try again.", domain, ShellQuote(path)),
			Code: "service_remove_failed",
		}
	}
	removed, err := removeServiceFile(path)
	if err != nil {
		return NotifyServiceResult{}, err
	}
	return NotifyServiceResult{Manager: "launchd", Unit: NotifyServiceLabel("darwin"), Path: path, Removed: removed}, nil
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
	if out, err := run(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
		return NotifyServiceResult{}, &UserError{
			Msg:  fmt.Sprintf("wrote %s, but systemctl --user daemon-reload failed: %s", path, serviceCmdDetail(out, err)),
			Hint: fmt.Sprintf("Run `systemctl --user daemon-reload && systemctl --user enable --now %s` from your desktop login session.", unit),
			Code: "service_enable_failed",
		}
	}
	if out, err := run(ctx, "systemctl", "--user", "enable", "--now", unit); err != nil {
		return NotifyServiceResult{}, &UserError{
			Msg:  fmt.Sprintf("wrote %s, but systemctl --user enable --now %s failed: %s", path, unit, serviceCmdDetail(out, err)),
			Hint: fmt.Sprintf("Run `systemctl --user enable --now %s` from your desktop login session.", unit),
			Code: "service_enable_failed",
		}
	}
	return NotifyServiceResult{Manager: "systemd", Unit: unit, Path: path}, nil
}

func uninstallSystemdNotify(ctx context.Context, path string, run func(context.Context, string, ...string) ([]byte, error)) (NotifyServiceResult, error) {
	unit := NotifyServiceLabel("linux")
	if out, err := run(ctx, "systemctl", "--user", "disable", "--now", unit); err != nil && !isSystemdUnitAbsent(out, err) {
		return NotifyServiceResult{}, &UserError{
			Msg:  fmt.Sprintf("could not stop %s: %s", unit, serviceCmdDetail(out, err)),
			Hint: fmt.Sprintf("Run `systemctl --user disable --now %s` from your desktop login session, then try again.", unit),
			Code: "service_remove_failed",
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
