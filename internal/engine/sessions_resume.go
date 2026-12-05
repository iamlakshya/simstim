package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

const (
	defaultResumeTimeout     = 90 * time.Second
	defaultResumeListTimeout = 30 * time.Second
)

// SessionResumer is the minimal host-connection contract needed to resume a
// stopped or ended session.
type SessionResumer interface {
	Resume(ctx context.Context, a client.ResumeArgs) (*client.ResumeResult, error)
}

// SessionLister is the optional host-connection contract used to inspect a
// session after an agent_running race refusal.
type SessionLister interface {
	Sessions(ctx context.Context) ([]client.Session, error)
}

var (
	_ SessionResumer = (*client.Conn)(nil)
	_ SessionLister  = (*client.Conn)(nil)
)

// ResumeSessionOutcome reports the result of ResumeSessionWithRace.
// When another client started the agent first and it is now running, Running
// carries the refreshed session row and Result is nil.
type ResumeSessionOutcome struct {
	Result  *client.ResumeResult
	Running *client.Session
}

// ResumeSessionRequest configures one shared session resume across CLI and TUI
// adapters (decision 0066).
type ResumeSessionRequest struct {
	Host          client.Host
	Session       client.Session
	Conn          SessionResumer
	Args          client.ResumeArgs
	PassedSecrets []string
	// FetchAttemptSecrets, when non-nil, overrides secret fetching per attempt
	// (used by CLI for interactive host-trust prompting across race retries).
	// The engine clears the returned map once the attempt returns.
	FetchAttemptSecrets func(ctx context.Context, host *client.Host, session client.Session) (map[string]api.Secret, error)
	// FetchSecrets fetches values for validated secret names. When nil and
	// PreFetchedSecrets is nil, Engine loads settings from its Store and calls
	// client.FetchSecrets. The engine clears the returned map once the attempt returns.
	FetchSecrets func(ctx context.Context, host client.Host, names []string) (map[string]api.Secret, error)
	// PreFetchedSecrets supplies already-resolved secrets when
	// HasPreFetchedSecrets is true. The caller retains ownership of this map.
	PreFetchedSecrets    map[string]api.Secret
	HasPreFetchedSecrets bool
	SecretTTY            bool
	// ListSessions, when non-nil, overrides session listing on an agent_running
	// race refusal. When nil, Conn is checked for SessionLister.
	ListSessions func(ctx context.Context) ([]client.Session, error)
	// EndedError, when non-nil, builds the error returned when a second
	// agent_running refusal still finds the session ended.
	EndedError func(host client.Host, row client.Session) error
	// BeforeResume, when non-nil, runs right before Conn.Resume (used by tests).
	BeforeResume func()
}

// ResumeSession validates and fetches any required secrets against e.store,
// refreshes mirrored laptop settings and git identity for mirrored walled
// sessions, and sends the resume request on req.Conn with e.store attached to
// the context.
func (e *Engine) ResumeSession(ctx context.Context, req ResumeSessionRequest) (*client.ResumeResult, error) {
	res, _, err := e.resumeSessionAttempt(ctx, req)
	return res, err
}

// ResumeSessionWithRace resumes an ended session and handles the race where
// another client started the agent between listing and resuming (returning
// agent_running). When the host now shows the agent running, Outcome.Running
// carries that row. When the agent ended again, it retries once; a second
// refusal of that kind returns the session-ended error.
func (e *Engine) ResumeSessionWithRace(ctx context.Context, req ResumeSessionRequest) (ResumeSessionOutcome, error) {
	cur := req
	for try := 0; ; try++ {
		res, updatedHost, err := e.resumeSessionAttempt(ctx, cur)
		cur.Host = updatedHost
		if err == nil {
			return ResumeSessionOutcome{Result: res}, nil
		}
		row, refused := e.refusedResumeRow(ctx, cur, err)
		switch {
		case !refused || row == nil:
			return ResumeSessionOutcome{}, err
		case !client.Ended(*row):
			return ResumeSessionOutcome{Running: row}, nil
		case try > 0:
			if cur.EndedError != nil {
				return ResumeSessionOutcome{}, cur.EndedError(cur.Host, *row)
			}
			return ResumeSessionOutcome{}, defaultResumeEndedError(cur.Host, *row)
		}
		cur.Session = *row
	}
}

func (e *Engine) resumeSessionAttempt(ctx context.Context, req ResumeSessionRequest) (*client.ResumeResult, client.Host, error) {
	cctx := e.clientCtx(ctx)
	host := req.Host
	a := req.Args
	a.ID = req.Session.ID

	switch {
	case req.FetchAttemptSecrets != nil:
		secrets, err := req.FetchAttemptSecrets(cctx, &host, req.Session)
		if err != nil {
			return nil, host, err
		}
		defer clear(secrets)
		a.Secrets = secrets
	case req.HasPreFetchedSecrets:
		a.Secrets = req.PreFetchedSecrets
	default:
		names, err := e.store.ResumeSecrets(host, req.Session, req.PassedSecrets)
		if err != nil {
			return nil, host, err
		}
		if req.FetchSecrets != nil {
			secrets, err := req.FetchSecrets(cctx, host, names)
			if err != nil {
				return nil, host, err
			}
			defer clear(secrets)
			a.Secrets = secrets
		} else {
			settings, err := e.store.LoadSettingsStrict()
			if err != nil {
				return nil, host, err
			}
			values, err := client.FetchSecrets(cctx, settings, names, req.SecretTTY)
			if err != nil {
				return nil, host, err
			}
			defer clear(values)
			for _, k := range req.Session.SSHKeys {
				val, ok := values[k]
				if !ok {
					continue
				}
				if err := client.ValidateSSHKeyMaterial(k, val); err != nil {
					return nil, host, err
				}
			}
			a.Secrets = values
		}
	}

	fc, ok := req.Conn.(featureChecker)
	hasMirror := ok && fc.HasFeature(api.FeatureMirror)
	if err := e.PopulateMirrorRefresh(cctx, req.Session, hasMirror, &a); err != nil {
		return nil, host, err
	}
	if req.BeforeResume != nil {
		req.BeforeResume()
	}
	rctx, cancel := context.WithTimeout(cctx, defaultResumeTimeout)
	defer cancel()
	res, err := req.Conn.Resume(rctx, a)
	return res, host, err
}

func (e *Engine) refusedResumeRow(ctx context.Context, req ResumeSessionRequest, err error) (*client.Session, bool) {
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "agent_running" {
		return nil, false
	}
	listFn := req.ListSessions
	if listFn == nil {
		if lister, ok := req.Conn.(SessionLister); ok {
			listFn = lister.Sessions
		}
	}
	if listFn == nil {
		return nil, true
	}
	lctx, cancel := context.WithTimeout(e.clientCtx(ctx), defaultResumeListTimeout)
	defer cancel()
	list, lerr := listFn(lctx)
	if lerr != nil {
		return nil, true
	}
	for i := range list {
		if list[i].ID == req.Session.ID {
			row := list[i]
			return &row, true
		}
	}
	return nil, true
}

func defaultResumeEndedError(h client.Host, row client.Session) error {
	name := row.Name
	if name == "" {
		name = row.ID
	}
	return &client.UserError{
		Msg:  fmt.Sprintf("the session %s on %s ended", client.CleanLine(name), client.CleanLine(h.Name)),
		Hint: fmt.Sprintf("%s resume %s", brand.Name, client.CommandTarget(h.Name, row.ID)),
		Code: "session_ended",
	}
}

// PopulateMirrorRefresh refreshes non-secret laptop agent settings and git
// identity on a for mirrored walled sessions whose host supports FeatureMirror.
func (e *Engine) PopulateMirrorRefresh(ctx context.Context, s client.Session, hasMirror bool, a *client.ResumeArgs) error {
	if a == nil {
		return nil
	}
	if !api.IsWalled(s.Wall) || s.Wall.GuestHome == "" || !hasMirror {
		a.RefreshMirror = false
		a.HomeFiles = nil
		a.HomeCleanDirs = nil
		a.GitUserName = ""
		a.GitUserEmail = ""
		return nil
	}
	if a.RefreshMirror {
		return nil
	}
	localDir := ""
	if wd, werr := os.Getwd(); werr == nil && s.Wall.WorkspaceGuest != "" {
		cleanWD := filepath.ToSlash(filepath.Clean(wd))
		if cleanWD == s.Wall.WorkspaceGuest || strings.HasPrefix(cleanWD, s.Wall.WorkspaceGuest+"/") {
			localDir = wd
		}
	}
	ref, err := client.PrepareMirrorRefresh(e.clientCtx(ctx), localDir, s.Agent)
	if err != nil {
		return err
	}
	a.RefreshMirror = true
	a.HomeFiles = ref.HomeFiles
	a.HomeCleanDirs = ref.HomeCleanDirs
	a.GitUserName = ref.GitUserName
	a.GitUserEmail = ref.GitUserEmail
	return nil
}
