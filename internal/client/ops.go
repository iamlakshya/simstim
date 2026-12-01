package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// Session is a session row, as the host reports it.
type Session = api.SessionInfo

// HostInfo is the host doctor's report.
type HostInfo = api.HostInfo

// NewArgs describes a new session.
type NewArgs = api.NewArgs

// TerminalArgs fills the terminal identity of a new session from this terminal.
func TerminalArgs(a NewArgs, cols, rows int) NewArgs {
	s, warn := DefaultStore().LoadSettingsChecked()
	if warn != "" {
		DebugLog().Warn("cannot read config.toml for terminal defaults", "warn", warn)
	}
	return SessionArgs(a, cols, rows, s)
}

// SessionArgs fills the terminal identity and settings-backed defaults of a
// new session from s using the default Store's environment.
func SessionArgs(a NewArgs, cols, rows int, s Settings) NewArgs {
	return SessionArgsFromEnv(a, cols, rows, s, DefaultStore().Getenv)
}

// SessionArgsFromEnv fills the terminal identity and settings-backed defaults
// of a new session using getenv for TERM, COLORTERM, TERM_PROGRAM and
// TERM_PROGRAM_VERSION.
func SessionArgsFromEnv(a NewArgs, cols, rows int, s Settings, getenv func(string) string) NewArgs {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	a.Term = getenv("TERM")
	a.ColorTerm = getenv("COLORTERM")
	a.TermProgram = getenv("TERM_PROGRAM")
	a.TermProgramVersion = getenv("TERM_PROGRAM_VERSION")
	a.Cols, a.Rows = cols, rows
	a.Inline = a.Inline || s.Agents.Inline
	return a
}

func (c *Conn) requireFeature(feature, purpose, code string) error {
	if c.HasFeature(feature) {
		return nil
	}
	return helperOldError(c.Host.Name, purpose, code)
}

func helperOldError(hostName, purpose, code string) *UserError {
	return &UserError{
		Msg:  "the helper on " + hostName + " is too old " + purpose,
		Hint: brand.Name + " host upgrade " + ShellQuote(hostName),
		Code: code,
	}
}

// CheckSessionName refuses name, a name that the user gives a session,
// when it looks like a session ID or is too long (api.CheckName), as the
// helper does too: an address with an ID's form always means an ID
// (cli-spec 9.2). The error has the code bad_name, and exit code 2.
func CheckSessionName(name string) error {
	if msg, hint, ok := api.CheckName(name); !ok {
		return &UserError{Msg: msg, Hint: hint, Code: "bad_name", Kind: KindUsage}
	}
	return nil
}

// Sessions lists a host's sessions, as the host sent them, without a row
// whose ID is not a session ID (ValidSessions).
func (c *Conn) Sessions(ctx context.Context) ([]Session, error) {
	var out []Session
	err := c.Call(ctx, api.OpLs, nil, &out)
	return ValidSessions(c.Host.Name, out), err
}

// NewSession starts a session. Unless a names a memory cap, the session gets
// the one in config.toml.
func (c *Conn) NewSession(ctx context.Context, a NewArgs) (*Session, error) {
	if err := CheckSessionName(a.Name); err != nil {
		return nil, err
	}
	a, err := withMemoryMaxContext(ctx, a)
	if err != nil {
		return nil, err
	}
	if a.Repo == "" && a.In == "" && !a.SeedWorkspace && strings.TrimSpace(a.Cwd) != "" &&
		!strings.EqualFold(strings.TrimSpace(a.Wall), "none") && c.HasFeature(api.FeaturePolicy) {
		if repo := c.detectHostRepoOrigin(ctx, a.Cwd); repo != "" {
			a.Repo = repo
		}
	}
	a, err = withPackageSettingsContext(ctx, a)
	if err != nil {
		return nil, err
	}
	a, err = c.withCacheSettings(a)
	if err != nil {
		return nil, err
	}
	var savedRef string
	a, savedRef, err = c.withPinnedImage(ctx, a)
	if err != nil {
		return nil, err
	}
	if err := c.RequireSecrets(a); err != nil {
		return nil, err
	}
	if err := c.RequireSSHKeys(a); err != nil {
		return nil, err
	}
	if err := c.needMakeFolder(a); err != nil {
		return nil, err
	}
	if len(a.RuntimeAssets) == 0 && !strings.EqualFold(strings.TrimSpace(a.Wall), "none") {
		if rm := DefaultRuntimeManifest(); len(rm.Items) > 0 {
			a.RuntimeAssets = append([]api.RuntimeAsset(nil), rm.Items...)
		}
	}
	if err := CheckStartAdvisories(ctx, c, a); err != nil {
		return nil, err
	}
	a, err = c.ensureSessionImage(ctx, a)
	if err != nil {
		return nil, err
	}
	var s Session
	if err := c.Call(ctx, api.OpNew, a, &s); err != nil {
		return nil, c.enrichNewError(ctx, savedRef, err)
	}
	if err := checkSessionID(c.Host.Name, s.ID); err != nil {
		return nil, err
	}
	return &s, nil
}

func (c *Conn) enrichDrainError(err error) error {
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "draining" || c.Host.Name == "" {
		return err
	}
	cp := *ue
	cp.Msg = strings.Replace(cp.Msg, "this host is draining (", c.Host.Name+" is draining (", 1)
	cp.Hint = strings.ReplaceAll(cp.Hint, "<host>", ShellQuote(c.Host.Name))
	return &cp
}

func (c *Conn) detectHostRepoOrigin(ctx context.Context, dir string) string {
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var info api.RepoInfo
	if err := c.Call(rctx, api.OpRepoInfo, api.RepoInfoArgs{Dir: dir, Changes: false}, &info); err != nil {
		return ""
	}
	return api.NormalizeRepoOrigin(info.Origin)
}

// StartDeferred finishes starting a session that was created with DeferStart
// after uploading its copy-in files and seed bundles over SFTP.
func (c *Conn) StartDeferred(ctx context.Context, a api.SessionStartArgs) (*Session, error) {
	if err := c.requireFeature(api.FeatureSeed, "for seed bundles and laptop copies", "helper_old"); err != nil {
		return nil, err
	}
	if len(a.Secrets) > 0 {
		s, err := storeFromContext(ctx).LoadSettingsStrict()
		if err != nil {
			return nil, err
		}
		if err := CheckSecretGrant(s, c.Host, sortedSecretKeys(a.Secrets)); err != nil {
			return nil, err
		}
	}
	if len(a.SSHKeys) > 0 {
		if err := c.RequireSSHKeys(NewArgs{SSHKeys: a.SSHKeys}); err != nil {
			return nil, err
		}
	}
	var s Session
	if err := c.Call(ctx, api.OpSessionStart, a, &s); err != nil {
		return nil, err
	}
	if err := checkSessionID(c.Host.Name, s.ID); err != nil {
		return nil, err
	}
	return &s, nil
}

// ApplyCopyIn places staged copy-in files into an existing session (for
// example on attach after a boot-time restore).
func (c *Conn) ApplyCopyIn(ctx context.Context, a api.CopyApplyArgs) error {
	if err := c.requireFeature(api.FeatureSeed, "for laptop file copies", "helper_old"); err != nil {
		return err
	}
	return c.Call(ctx, api.OpCopyApply, a, nil)
}

// RefreshMirror updates a mirrored session's stored laptop agent settings and
// git identity on the host so the next start applies fresh copies (decision 0061).
func (c *Conn) RefreshMirror(ctx context.Context, a api.MirrorRefreshArgs) error {
	if err := c.requireFeature(api.FeatureMirror, "to mirror laptop settings", "helper_old"); err != nil {
		return err
	}
	return c.Call(ctx, api.OpMirrorRefresh, a, nil)
}

// needMakeFolder fails when a start asks the host's helper to make its folder,
// and the helper is too old to do that. An older helper ignores the request.
func (c *Conn) needMakeFolder(a NewArgs) error {
	if !a.MakeFolder {
		return nil
	}
	return c.requireFeature("mkdir", "to make folders", "helper_old")
}

// DeleteResult says what deleting a session did.
type DeleteResult = api.DeleteResult

// DeleteSession stops and removes a session. The result says what happened to
// its worktree, if it had one.
func (c *Conn) DeleteSession(ctx context.Context, id string) error {
	_, err := c.Delete(ctx, id)
	return err
}

// Delete stops and removes a session, and reports what happened to its worktree.
func (c *Conn) Delete(ctx context.Context, id string) (DeleteResult, error) {
	var r DeleteResult
	err := c.Call(ctx, api.OpDelete, api.DeleteArgs{ID: id}, &r)
	if err == nil && r.Deleted {
		ForgetCopyIn(c.Host.Name, id)
	}
	return r, err
}

// DeleteNamed deletes the session id only while its name is still name,
// the name that the user confirmed: the host refuses the delete with
// session_renamed after a rename. The name is sent also when it is empty,
// as for a session with no name, which a rename may give one. A helper
// from before this ignores the name, and deletes.
func (c *Conn) DeleteNamed(ctx context.Context, id, name string) (DeleteResult, error) {
	var r DeleteResult
	err := c.Call(ctx, api.OpDelete, api.DeleteArgs{ID: id, Name: &name}, &r)
	if err == nil && r.Deleted {
		ForgetCopyIn(c.Host.Name, id)
	}
	return r, err
}

// DeleteLines say what deleting the session s on host does, for the
// question before it: what stops, and what stays. The launcher's delete
// sheet and the rm command ask with the same lines. folder is the
// session's folder as the user reads it, such as ~/src/app. The host's
// words are cleaned of control and hidden characters.
//
// A folder stays, except a worktree that the session made: the host
// removes it with its branch when it has no changes and no new commits.
// The helper does not say which session made a worktree, so a folder in
// the helper's worktrees gets a line that is true either way.
func DeleteLines(s Session, host, folder string) []string {
	oneLine := strings.NewReplacer("\r\n", " ", "\n", " ", "\t", " ")
	agent := api.CleanText(oneLine.Replace(s.Agent), 200)
	host = api.CleanText(oneLine.Replace(host), 200)
	folder = api.CleanText(oneLine.Replace(folder), 1000)
	if api.IsWalled(s.Wall) {
		level := api.CleanText(oneLine.Replace(s.Wall.Level), 40)
		if level == "" {
			level = "walled"
		}
		if s.SandboxOf != "" {
			if Ended(s) {
				return []string{
					fmt.Sprintf("This removes the session from %s.", host),
					"The sandbox and its other sessions stay.",
				}
			}
			return []string{
				fmt.Sprintf("This stops %s on %s and removes this session from the sandbox.", agent, host),
				"The sandbox and its other sessions stay. Unsaved work in the agent is lost.",
			}
		}
		if Ended(s) {
			return []string{
				fmt.Sprintf("This deletes the %s sandbox on %s, its workspace disk, its state and its audit log.", level, host),
				"Any unpulled commits or files left inside the sandbox are lost. Pull what you want to keep first.",
			}
		}
		return []string{
			fmt.Sprintf("This stops %s on %s and deletes its %s sandbox, its workspace disk, its state and its audit log.", agent, host, level),
			"Any unpulled commits or files left inside the sandbox are lost. Pull what you want to keep first.",
		}
	}
	stays := fmt.Sprintf("The folder %s stays.", folder)
	if MaybeWorktree(s) {
		stays = fmt.Sprintf("If the session made the worktree %s, it goes with its branch, unless it has changes or new commits.", folder)
	}
	if Ended(s) {
		// Nothing runs that could lose work: say only what goes.
		return []string{fmt.Sprintf("This removes the session from %s.", host), stays}
	}
	return []string{
		fmt.Sprintf("This stops %s on %s and removes the session.", agent, host),
		stays + " Unsaved work in the agent is lost.",
	}
}

// MaybeWorktree reports whether the session s runs in the helper's folder
// of worktrees on the host. The session may have made that worktree, or
// may only have started in it.
func MaybeWorktree(s Session) bool {
	return strings.Contains(s.Cwd, "/"+brand.Name+"/worktrees/")
}

// Port is a TCP port a session listens on.
type Port = api.Port

// Ports lists the TCP ports a session's processes listen on.
func (c *Conn) Ports(ctx context.Context, id string) ([]Port, error) {
	var out []Port
	err := c.Call(ctx, api.OpPorts, api.PortsArgs{ID: id}, &out)
	return out, err
}

// PortGrantResult is the supervisor's answer to GrantPort.
type PortGrantResult = api.PortGrantResult

// GrantPort asks a walled session's supervisor to expose guest port on a
// private host Unix socket for ssh -L forwarding (spec 7.4).
func (c *Conn) GrantPort(ctx context.Context, id string, port int) (PortGrantResult, error) {
	var out PortGrantResult
	err := c.Call(ctx, api.OpPortGrant, api.PortGrantArgs{ID: id, Port: port}, &out)
	return out, err
}

// RevokePort closes and removes a walled session's forwarded port Unix socket.
func (c *Conn) RevokePort(ctx context.Context, id string, port int) error {
	return c.Call(ctx, api.OpPortRevoke, api.PortGrantArgs{ID: id, Port: port}, nil)
}

// RecordPulled records commit OIDs successfully pulled from session id in its
// manifest on the host (isolation spec 6.10).
func (c *Conn) RecordPulled(ctx context.Context, id string, commits []string) error {
	if len(commits) == 0 || !c.HasFeature(api.FeaturePulled) {
		return nil
	}
	return c.Call(ctx, api.OpPulled, api.PulledArgs{ID: id, Commits: commits}, nil)
}

// RenameSession renames a session.
func (c *Conn) RenameSession(ctx context.Context, id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return &UserError{Msg: "a name is needed", Hint: "Pass a non-empty name for the session.", Code: "bad_name", Kind: KindUsage}
	}
	if err := CheckSessionName(name); err != nil {
		return err
	}
	return c.Call(ctx, api.OpRename, api.RenameArgs{ID: id, Name: name}, nil)
}

// Doctor asks the host to check itself.
func (c *Conn) Doctor(ctx context.Context) (HostInfo, error) {
	var d HostInfo
	err := c.Call(ctx, api.OpDoctor, nil, &d)
	return d, err
}

// Facts asks the host for its read-only placement facts (isolation spec 14.10.2).
func (c *Conn) Facts(ctx context.Context) (api.HostFacts, error) {
	var out api.HostFacts
	err := c.Call(ctx, api.OpHostFacts, nil, &out)
	return out, err
}

// Drain turns host draining on with reason, or off when on is false
// (isolation spec 14.11.3).
func (c *Conn) Drain(ctx context.Context, on bool, reason string) (api.DrainResult, error) {
	if err := c.requireFeature(api.FeatureDrain, "for host drain", "helper_old"); err != nil {
		return api.DrainResult{}, err
	}
	var out api.DrainResult
	err := c.Call(ctx, api.OpHostDrain, api.DrainArgs{On: on, Reason: reason}, &out)
	return out, err
}

// CapProbe runs the host's read-only sandbox probe (isolation spec 14.3).
// A helper without the "sandbox" feature fails with wall_helper_old.
func (c *Conn) CapProbe(ctx context.Context, releaseURL string) (api.CapProbe, error) {
	if err := c.requireFeature("sandbox", "for sandboxes", "wall_helper_old"); err != nil {
		return api.CapProbe{}, err
	}
	var args any
	if releaseURL != "" {
		args = api.SandboxProbeArgs{ReleaseURL: releaseURL}
	}
	var out api.CapProbe
	err := c.Call(ctx, api.OpSandboxProbe, args, &out)
	return out, err
}

// Prepare runs the host's sandbox.prepare test boot at the host's best ready
// wall level (or a.Level when set) and returns its boot time (isolation spec
// 14.3). A helper without the "sandbox.prepare" feature fails with
// wall_helper_old.
func (c *Conn) Prepare(ctx context.Context, a api.PrepareArgs) (api.PrepareResult, error) {
	if err := c.requireFeature(api.FeaturePrepare, "for sandbox test boots", "wall_helper_old"); err != nil {
		return api.PrepareResult{}, err
	}
	var out api.PrepareResult
	err := c.Call(ctx, api.OpSandboxPrepare, a, &out)
	return CleanPrepareResult(out), err
}

// Peek returns the newest output of a session, for a preview.
func (c *Conn) Peek(ctx context.Context, id string, n int) (data []byte, cols, rows int, err error) {
	var r api.PeekResult
	err = c.Call(ctx, api.OpPeek, api.PeekArgs{ID: id, Bytes: n}, &r)
	return r.Data, r.Cols, r.Rows, err
}

// SetupResult reports what host setup did.
type SetupResult = api.SetupResult

const setupInfocmpTimeout = 3 * time.Second

// Setup turns on linger and installs this terminal's terminfo on the host.
func (c *Conn) Setup(ctx context.Context) (SetupResult, error) {
	args := api.SetupArgs{Linger: true, Terminfo: map[string]string{}}
	if t := storeFromContext(ctx).Getenv("TERM"); t != "" && t != "xterm-256color" && t != "xterm" {
		icCtx, cancel := context.WithTimeout(ctx, setupInfocmpTimeout)
		// TERM is passed after "--" as one argument to infocmp, never to a shell.
		cmd := exec.CommandContext(icCtx, "infocmp", "-x", "--", t) //nolint:gosec // G204/G702: see above
		cmd.WaitDelay = time.Second
		src, err := runBoundedOutput(cmd, maxLocalCmdOutputBytes)
		cancel()
		if err != nil {
			DebugLog().Debug("infocmp failed; skipping local terminfo upload", "term", t, "err", err)
		} else if len(src) > 0 {
			args.Terminfo[t] = string(src)
		}
	}
	var r SetupResult
	err := c.Call(ctx, api.OpSetup, args, &r)
	return r, err
}

// SendText types text into a session without attaching.
func (c *Conn) SendText(ctx context.Context, id, text string, enter bool) error {
	return c.Call(ctx, api.OpSend, api.SendArgs{ID: id, Text: text, Enter: enter}, nil)
}

// RestoreResult is one session that restore looked at.
type RestoreResult = api.RestoreResult

// Restore asks the host to start again sessions a restart stopped.
func (c *Conn) Restore(ctx context.Context, all bool) ([]RestoreResult, error) {
	var out []RestoreResult
	err := c.Call(ctx, api.OpRestore, api.RestoreArgs{All: all}, &out)
	return out, err
}

// RemotePath turns a path under this machine's home folder into the same path
// under the host's home folder. Shells expand ~ before the client sees it, so
// "--dir ~/src/app" arrives as /Users/me/src/app and must become ~/src/app.
func RemotePath(p string) string {
	h, err := os.UserHomeDir()
	if err != nil || h == "" || h == "/" {
		return p
	}
	if p == h {
		return "~"
	}
	if rest, ok := strings.CutPrefix(p, h+"/"); ok {
		return "~/" + rest
	}
	return p
}

// FoldersResult is what the new-session dialog completes folders from.
type FoldersResult = api.FoldersResult

// Folders completes a folder path on the host and suggests recent folders and repositories.
func (c *Conn) Folders(ctx context.Context, prefix string) (FoldersResult, error) {
	var r FoldersResult
	err := c.Call(ctx, api.OpFolders, api.FoldersArgs{Prefix: prefix, Limit: 12}, &r)
	return r, err
}

// PurgeResult reports what host.purge removed and what remains on the host.
type PurgeResult = api.PurgeResult

// Purge removes everything the helper put on the host (isolation spec 14.12).
// A helper without the "purge" feature fails with wall_helper_old.
func (c *Conn) Purge(ctx context.Context, a api.PurgeArgs) (PurgeResult, error) {
	if err := c.requireFeature(api.FeaturePurge, "for host rm --purge", "wall_helper_old"); err != nil {
		return PurgeResult{}, err
	}
	var res PurgeResult
	err := c.Call(ctx, api.OpHostPurge, a, &res)
	return res, err
}
