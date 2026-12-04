package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

const defaultResumeTimeout = 90 * time.Second

// SessionResumer is the minimal host-connection contract needed to resume a
// stopped or ended session.
type SessionResumer interface {
	Resume(ctx context.Context, a client.ResumeArgs) (*client.ResumeResult, error)
}

var _ SessionResumer = (*client.Conn)(nil)

// ResumeSessionRequest configures one shared session resume across CLI and TUI
// adapters (decision 0066).
type ResumeSessionRequest struct {
	Host          client.Host
	Session       client.Session
	Conn          SessionResumer
	Args          client.ResumeArgs
	PassedSecrets []string
	// FetchSecrets fetches values for validated secret names. When nil and
	// PreFetchedSecrets is nil, Engine loads settings from its Store and calls
	// client.FetchSecrets.
	FetchSecrets func(ctx context.Context, host client.Host, names []string) (map[string]api.Secret, error)
	// PreFetchedSecrets supplies already-resolved secrets (used by CLI after
	// interactive host-trust prompting) when HasPreFetchedSecrets is true.
	PreFetchedSecrets    map[string]api.Secret
	HasPreFetchedSecrets bool
	SecretTTY            bool
	// BeforeResume, when non-nil, runs right before Conn.Resume (used by tests).
	BeforeResume func()
}

// ResumeSession validates and fetches any required secrets against e.store,
// refreshes mirrored laptop settings and git identity for mirrored walled
// sessions, and sends the resume request on req.Conn with e.store attached to
// the context.
func (e *Engine) ResumeSession(ctx context.Context, req ResumeSessionRequest) (*client.ResumeResult, error) {
	cctx := e.clientCtx(ctx)
	a := req.Args
	a.ID = req.Session.ID

	if req.HasPreFetchedSecrets {
		a.Secrets = req.PreFetchedSecrets
	} else {
		names, err := e.store.ResumeSecrets(req.Host, req.Session, req.PassedSecrets)
		if err != nil {
			return nil, err
		}
		if req.FetchSecrets != nil {
			secrets, err := req.FetchSecrets(cctx, req.Host, names)
			if err != nil {
				return nil, err
			}
			a.Secrets = secrets
		} else {
			settings := e.store.LoadSettings()
			values, err := client.FetchSecrets(cctx, settings, names, req.SecretTTY)
			if err != nil {
				return nil, err
			}
			for _, k := range req.Session.SSHKeys {
				val, ok := values[k]
				if !ok {
					continue
				}
				if err := client.ValidateSSHKeyMaterial(k, val); err != nil {
					clear(values)
					return nil, err
				}
			}
			a.Secrets = values
		}
	}

	fc, ok := req.Conn.(featureChecker)
	hasMirror := ok && fc.HasFeature(api.FeatureMirror)
	if err := e.PopulateMirrorRefresh(cctx, req.Session, hasMirror, &a); err != nil {
		return nil, err
	}
	if req.BeforeResume != nil {
		req.BeforeResume()
	}
	rctx, cancel := context.WithTimeout(cctx, defaultResumeTimeout)
	defer cancel()
	return req.Conn.Resume(rctx, a)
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
