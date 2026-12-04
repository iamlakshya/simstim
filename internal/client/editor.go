package client

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/sshconfig"
)

// Supported editor CLI names for `open` and `[sessions] editor` (decision 0067).
const (
	EditorCode   = "code"
	EditorCursor = "cursor"
	EditorZed    = "zed"
)

// SupportedEditors returns the supported editors in auto-detection order.
func SupportedEditors() []string { return []string{EditorCode, EditorCursor, EditorZed} }

// SSHConfigResult reports the files written by SetupSSHConfig.
type SSHConfigResult struct {
	ConfigPath     string
	KnownHostsPath string
	IncludeChanged bool
}

// OpenEditorOptions controls how OpenSessionInEditor resolves and starts the editor.
type OpenEditorOptions struct {
	Editor       string
	ConfigEditor string
	LookPath     func(string) (string, error)
	Launch       func(ctx context.Context, bin string, args []string) error
}

// OpenEditorResult describes the editor that OpenSessionInEditor started.
type OpenEditorResult struct {
	Editor    string
	SSHHost   string
	Workspace string
	// Notice holds sshconfig.TrustNotice the first time open runs on this laptop.
	Notice string
}

// ParseEditor validates an editor name ("code", "cursor" or "zed").
// An empty string returns "" with no error.
func ParseEditor(raw string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(raw))
	switch name {
	case "", EditorCode, EditorCursor, EditorZed:
		return name, nil
	default:
		return "", &UserError{
			Msg:  fmt.Sprintf("unknown editor %q (use code, cursor or zed)", raw),
			Hint: brand.Name + " open <host>/<session> --editor code",
			Code: "bad_editor",
			Kind: KindUsage,
		}
	}
}

// ResolveEditor picks the editor from the flag value, then config.toml, then
// the first supported editor found on PATH.
func ResolveEditor(flagVal, cfgVal string, look func(string) (string, error)) (name, bin string, err error) {
	if look == nil {
		look = exec.LookPath
	}
	if strings.TrimSpace(flagVal) != "" {
		return resolveNamedEditor(flagVal, false, look)
	}
	if strings.TrimSpace(cfgVal) != "" {
		return resolveNamedEditor(cfgVal, true, look)
	}
	for _, candidate := range SupportedEditors() {
		if path, lerr := look(candidate); lerr == nil {
			return candidate, path, nil
		}
	}
	return "", "", &UserError{
		Msg:  "no supported editor (code, cursor or zed) found on your PATH",
		Hint: fmt.Sprintf("Install VS Code, Cursor or Zed (with its command-line launcher on PATH), or pass %s open --editor code|cursor|zed.", brand.Name),
		Code: "no_editor",
	}
}

func resolveNamedEditor(raw string, fromConfig bool, look func(string) (string, error)) (string, string, error) {
	name, err := ParseEditor(raw)
	if err != nil {
		return "", "", err
	}
	path, err := look(name)
	if err == nil {
		return name, path, nil
	}
	if fromConfig {
		return "", "", &UserError{
			Msg:  fmt.Sprintf("configured editor %s is not on your PATH", name),
			Hint: fmt.Sprintf("Install %s, pass --editor, or change [sessions] editor in config.toml.", name),
			Code: "editor_not_found",
		}
	}
	return "", "", &UserError{
		Msg:  name + " is not on your PATH",
		Hint: editorInstallHint(name),
		Code: "editor_not_found",
	}
}

func editorInstallHint(editor string) string {
	switch editor {
	case EditorCode:
		return "Install VS Code and its 'code' command-line launcher, or pass --editor cursor|zed."
	case EditorCursor:
		return "Install Cursor and its 'cursor' command-line launcher, or pass --editor code|zed."
	case EditorZed:
		return "Install Zed and its 'zed' command-line launcher, or pass --editor code|cursor."
	default:
		return "Install the editor and add its command-line launcher to your PATH."
	}
}

// EditorWorkspace returns the path inside the session that the editor opens.
func EditorWorkspace(s Session) string {
	if api.IsWalled(s.Wall) && s.Wall != nil {
		if ws := strings.TrimSpace(s.Wall.WorkspaceGuest); ws != "" {
			return ws
		}
	}
	if cwd := strings.TrimSpace(s.Cwd); cwd != "" {
		return cwd
	}
	return "/"
}

// EditorSSHHost builds the <id>.<host>.<brand> SSH target for s on hostName.
func EditorSSHHost(hostName string, s Session) (string, error) {
	target, err := sshconfig.TargetHost(s.ID, hostName)
	if err != nil {
		return "", &UserError{
			Msg:  fmt.Sprintf("cannot build an SSH host name for %s/%s: %s", hostName, s.ID, err.Error()),
			Hint: fmt.Sprintf("Use a host name with lower-case letters, digits and hyphens, or connect with %s shell.", brand.Name),
			Code: "bad_ssh_target",
			Kind: KindUsage,
		}
	}
	return target, nil
}

// EditorLaunchArgs builds the CLI arguments for opening workspace over Remote
// SSH in editor.
func EditorLaunchArgs(editor, sshHost, workspace string) ([]string, error) {
	switch editor {
	case EditorCode, EditorCursor:
		return []string{"--remote", "ssh-remote+" + sshHost, workspace}, nil
	case EditorZed:
		path := workspace
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		u := &url.URL{Scheme: "ssh", Host: sshHost, Path: path}
		return []string{u.String()}, nil
	default:
		return nil, &UserError{
			Msg:  fmt.Sprintf("unknown editor %q (use code, cursor or zed)", editor),
			Hint: brand.Name + " open <host>/<session> --editor code",
			Code: "bad_editor",
			Kind: KindUsage,
		}
	}
}

// EditorNoticePath is the marker file recording that the one-time editor
// trust warning has already been shown on this laptop.
func EditorNoticePath() string {
	return editorNoticePathAt(StateDir())
}

func editorNoticePathAt(stateDir string) string {
	return filepath.Join(stateDir, "editor-notice-seen")
}

// ShouldShowEditorNotice reports whether the untrusted-repository editor
// warning has not been shown yet on this laptop.
func ShouldShowEditorNotice() bool {
	return shouldShowEditorNoticeAt(StateDir())
}

func shouldShowEditorNoticeAt(stateDir string) bool {
	if stateDir == "" {
		return false
	}
	_, err := os.Stat(editorNoticePathAt(stateDir))
	return errors.Is(err, os.ErrNotExist)
}

// MarkEditorNoticeShown records that the one-time editor trust warning was
// shown on this laptop.
func MarkEditorNoticeShown() error {
	return markEditorNoticeShownAt(StateDir())
}

func markEditorNoticeShownAt(stateDir string) error {
	if stateDir == "" {
		return nil
	}
	return writeFileAtomic(editorNoticePathAt(stateDir), []byte("1\n"))
}

// CheckLocalOpenSSH verifies the local OpenSSH client is not vulnerable to
// CVE-2023-51385 before writing ProxyCommand config.
func CheckLocalOpenSSH(ctx context.Context) error {
	err := sshconfig.CheckOpenSSH(ctx, "ssh")
	if errors.Is(err, sshconfig.ErrOldOpenSSH) {
		return &UserError{
			Msg:  "This ssh passes shell characters in host names to ProxyCommand",
			Hint: "Update OpenSSH to 9.6 or later.",
			Code: "ssh_old",
		}
	}
	return err
}

// ProxyBinary returns the raw client executable name or path that ssh-config
// puts in ProxyCommand: brand.Name when the copy on PATH is this executable,
// or this executable's unquoted path otherwise.
func ProxyBinary(look func(string) (string, error)) string {
	if look == nil {
		look = exec.LookPath
	}
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return brand.Name
	}
	if onPath, err := look(brand.Name); err == nil && sameFile(onPath, exe) {
		return brand.Name
	}
	return exe
}

func sameFile(a, b string) bool {
	ai, err := os.Stat(a)
	if err != nil {
		return false
	}
	bi, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(ai, bi)
}

// SetupSSHConfig checks local OpenSSH, writes ~/.ssh/<name>/config and
// known_hosts, and ensures the Include line is at the top of ~/.ssh/config.
func SetupSSHConfig(ctx context.Context, home string, look func(string) (string, error)) (SSHConfigResult, error) {
	if err := CheckLocalOpenSSH(ctx); err != nil {
		return SSHConfigResult{}, err
	}
	key, err := sshconfig.EnsureHostKey(storeFromContext(ctx).StateDir())
	if err != nil {
		return SSHConfigResult{}, err
	}
	cfgPath, khPath, err := sshconfig.WriteFiles(home, key, ProxyBinary(look))
	if err != nil {
		if errors.Is(err, sshconfig.ErrInvalidProxyCmd) {
			return SSHConfigResult{}, &UserError{
				Msg:  "invalid client executable path for ProxyCommand",
				Hint: "Move the executable to a path without control characters and run " + brand.Name + " ssh-config again.",
				Code: "bad_proxy_cmd",
			}
		}
		return SSHConfigResult{}, err
	}
	changed, err := sshconfig.EnsureInclude(home)
	if err != nil {
		return SSHConfigResult{}, err
	}
	return SSHConfigResult{
		ConfigPath:     cfgPath,
		KnownHostsPath: khPath,
		IncludeChanged: changed,
	}, nil
}

const maxEditorOutputBytes = 64 << 10

var editorWaitDelay = 2 * time.Second

// LaunchEditor starts bin with args and waits up to 30 seconds for the editor
// launcher command to hand off to its GUI window.
func LaunchEditor(ctx context.Context, bin string, args []string) error {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// bin is resolved by ResolveEditor from the fixed SupportedEditors table.
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.WaitDelay = editorWaitDelay
	out, err := runBoundedCombinedOutput(cmd, maxEditorOutputBytes)
	if err == nil || (cctx.Err() == nil && errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success()) {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		return context.Canceled
	}
	detail := strings.TrimSpace(string(out))
	msg := fmt.Sprintf("could not start %s: %v", filepath.Base(bin), err)
	if detail != "" {
		msg = fmt.Sprintf("could not start %s: %s", filepath.Base(bin), CleanLine(detail))
	}
	return &UserError{
		Msg:  msg,
		Hint: fmt.Sprintf("Check that %s works from your shell, or try %s ssh-config.", filepath.Base(bin), brand.Name),
		Code: "editor_failed",
	}
}

// OpenSessionInEditor resolves the editor, builds its Remote-SSH target for s
// on host, starts the editor, and returns the one-time trust notice when not
// shown yet.
func OpenSessionInEditor(ctx context.Context, host Host, s Session, opts OpenEditorOptions) (OpenEditorResult, error) {
	name, bin, err := ResolveEditor(opts.Editor, opts.ConfigEditor, opts.LookPath)
	if err != nil {
		return OpenEditorResult{}, err
	}
	sshHost, err := EditorSSHHost(host.Name, s)
	if err != nil {
		return OpenEditorResult{}, err
	}
	workspace := EditorWorkspace(s)
	args, err := EditorLaunchArgs(name, sshHost, workspace)
	if err != nil {
		return OpenEditorResult{}, err
	}
	launch := opts.Launch
	if launch == nil {
		launch = LaunchEditor
	}
	if err := launch(ctx, bin, args); err != nil {
		return OpenEditorResult{}, err
	}
	res := OpenEditorResult{
		Editor:    name,
		SSHHost:   sshHost,
		Workspace: workspace,
	}
	stateDir := storeFromContext(ctx).StateDir()
	if shouldShowEditorNoticeAt(stateDir) {
		res.Notice = sshconfig.TrustNotice
		if err := markEditorNoticeShownAt(stateDir); err != nil {
			DebugLog().Debug("mark editor notice shown failed", "err", err)
		}
	}
	return res, nil
}
