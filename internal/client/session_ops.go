package client

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// Session is a session row, as the host reports it.
type Session = api.SessionInfo

// NewArgs describes a new session.
type NewArgs = api.NewArgs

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
	a, err = c.withCacheSettings(ctx, a)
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

// Peek returns the newest output of a session, for a preview.
func (c *Conn) Peek(ctx context.Context, id string, n int) (data []byte, cols, rows int, err error) {
	var r api.PeekResult
	err = c.Call(ctx, api.OpPeek, api.PeekArgs{ID: id, Bytes: n}, &r)
	return r.Data, r.Cols, r.Rows, err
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
