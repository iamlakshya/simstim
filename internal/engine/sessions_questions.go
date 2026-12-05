package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

// CreateSessionRequest configures one low-level session creation turn (or
// interactive question-answer loop) against an already-opened SessionConn.
type CreateSessionRequest struct {
	Host               client.Host
	Conn               SessionConn
	Args               client.NewArgs
	SetupAnswers       client.SetupAnswers
	SetupAnswered      bool
	GrantAnswers       client.GrantAnswers
	GrantAnswered      bool
	ReturnQuestions    bool
	SkipRuntimeUpgrade bool
	Interactive        bool
	HostLockHeld       bool
	RuntimeManifest    func() api.RuntimeManifest
	LoadSetupAnswers   func(string) client.SetupAnswers
	LoadGrantAnswers   func(string) client.GrantAnswers
	RememberSetup      func(context.Context, string, string, bool, string) (*client.UserError, error)
	RememberGrants     func(context.Context, string, string, string, map[string]bool) (*client.UserError, error)
}

// SessionStartTimeout returns the per-attempt RPC timeout for creating a
// session at wallLevel. First walled starts may download and verify a pinned
// agent release artefact on the host, so they receive a 5-minute budget.
func SessionStartTimeout(wallLevel string) time.Duration {
	if wallLevel != "" && wallLevel != api.LevelNone && wallLevel != "plain" {
		return 5 * time.Minute
	}
	return 60 * time.Second
}

// CreateSession loads remembered content-bound setup/grant answers, runs
// on-use runtime upgrades for microvm/gvisor when applicable, creates the
// session on req.Conn, and handles folder/grant/setup questions through obs
// (or returns them to the caller when req.ReturnQuestions is true).
func (e *Engine) CreateSession(ctx context.Context, req CreateSessionRequest, obs Observer) (*StartSessionResult, error) {
	obs = SafeObserver(obs)
	if req.Host.IsSessionMachine() && !req.HostLockHeld {
		unlock, err := e.store.LockHostShared(e.clientCtx(ctx), req.Host.Name)
		if err != nil {
			return nil, err
		}
		defer unlock()
	}
	a := req.Args
	state := &createSessionState{
		store:         e.store,
		host:          req.Host.Name,
		setupAnswers:  req.SetupAnswers,
		setupAnswered: req.SetupAnswered,
		grantAnswers:  req.GrantAnswers,
		grantAnswered: req.GrantAnswered,
	}
	state.loadTrustAnswers(req, &a, obs)

	if !req.SkipRuntimeUpgrade {
		if cc := clientConnOf(req.Conn); cc != nil {
			if err := e.upgradeRuntimeOnStart(e.clientCtx(ctx), cc, req.Host, a, req.Interactive, req.RuntimeManifest, obs); err != nil {
				return state.result(req.Host, a, nil), err
			}
		}
	}

	timeout := SessionStartTimeout(a.Wall)
	grantSkips := 0
	for {
		cctx, cancel := context.WithTimeout(e.clientCtx(ctx), timeout)
		s, err := req.Conn.NewSession(cctx, a)
		cancel()
		if err == nil {
			if s != nil {
				for _, n := range s.Notes {
					emitNoteStep(obs, "session.sandbox_file", "sandbox_file", n)
				}
			}
			return state.result(req.Host, a, s), nil
		}
		if req.ReturnQuestions {
			return state.result(req.Host, a, s), EnrichStartFailedError(req.Host.Name, err)
		}
		handled, herr := e.handleCreateQuestion(ctx, req, state, &a, &grantSkips, err, obs)
		if !handled {
			return state.result(req.Host, a, s), EnrichStartFailedError(req.Host.Name, err)
		}
		if herr != nil {
			return state.result(req.Host, a, nil), herr
		}
	}
}

type createSessionState struct {
	store         *client.Store
	host          string
	setupAnswers  client.SetupAnswers
	setupAnswered bool
	setupWarning  *client.UserError
	grantAnswers  client.GrantAnswers
	grantAnswered bool
	grantWarning  *client.UserError
}

func (st *createSessionState) loadTrustAnswers(req CreateSessionRequest, a *client.NewArgs, obs Observer) {
	if a.Setup == "" && !st.setupAnswered {
		loader := req.LoadSetupAnswers
		if loader == nil {
			loader = st.store.LoadSetupAnswers
		}
		st.setupAnswers = loader(st.host)
		st.setupAnswered = true
		st.setupWarning = st.setupAnswers.Warning
		emitWarningStep(obs, "session.setup_answers_warning", "setup_answers", st.setupWarning)
		st.setupAnswers.Apply(a)
	}
	if !st.grantAnswered {
		loader := req.LoadGrantAnswers
		if loader == nil {
			loader = st.store.LoadGrantAnswers
		}
		st.grantAnswers = loader(st.host)
		st.grantAnswered = true
		st.grantWarning = st.grantAnswers.Warning
		emitWarningStep(obs, "session.grant_answers_warning", "grant_answers", st.grantWarning)
		st.grantAnswers.Apply(a)
	}
}

func (st *createSessionState) result(h client.Host, a client.NewArgs, s *client.Session) *StartSessionResult {
	return &StartSessionResult{
		Host:          h,
		Session:       s,
		ResolvedArgs:  a,
		SetupAnswers:  st.setupAnswers,
		SetupAnswered: st.setupAnswered,
		GrantAnswers:  st.grantAnswers,
		GrantAnswered: st.grantAnswered,
		SetupWarning:  st.setupWarning,
		GrantWarning:  st.grantWarning,
	}
}

func (e *Engine) handleCreateQuestion(
	ctx context.Context,
	req CreateSessionRequest,
	st *createSessionState,
	a *client.NewArgs,
	grantSkips *int,
	origErr error,
	obs Observer,
) (bool, error) {
	if q, ok := client.FolderQuestionOf(origErr); ok && !a.MakeFolder {
		return true, handleFolderAsk(ctx, st.host, q, a, obs)
	}
	if q, ok := client.GrantQuestionOf(origErr); ok {
		return true, handleGrantAsk(ctx, req, st, q, a, grantSkips, origErr, obs)
	}
	if q, ok := client.SetupQuestionOf(origErr); ok && a.Setup == "" {
		return true, handleSetupAsk(ctx, req, st, q, a, obs)
	}
	return false, nil
}

func handleFolderAsk(ctx context.Context, host string, q client.FolderQuestion, a *client.NewArgs, obs Observer) error {
	folder := client.ShowPath(q.Folder)
	ans, err := obs.Ask(ctx, Question{
		Prompt: MustPrompt(PromptIDMakeFolder),
		Text:   "Make it?",
		Need:   fmt.Sprintf("a yes to make the folder %s, which does not exist on %s", folder, client.CleanLine(host)),
		Target: q.Folder,
		Detail: map[string]any{"host": host, "question": q},
	})
	if err != nil {
		return err
	}
	if !ans.Confirmed {
		return cancelledError(context.Canceled)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	a.MakeFolder = true
	return nil
}

func handleGrantAsk(
	ctx context.Context,
	req CreateSessionRequest,
	st *createSessionState,
	q client.GrantQuestion,
	a *client.NewArgs,
	skips *int,
	origErr error,
	obs Observer,
) error {
	past := st.grantAnswers.Past(q)
	if q.Kept != "" {
		emitNoteStep(obs, "session.worktree_kept", "worktree_kept", fmt.Sprintf("On %s: %s", st.host, client.CleanPath(q.Kept)))
	}
	ans, err := obs.Ask(ctx, Question{
		Prompt:  MustPrompt(PromptIDRepoGrants),
		Text:    "Allow proposed network grants?",
		Need:    "an answer for the proposed network grants of " + client.ShowPath(q.Repo),
		Target:  q.Repo,
		Choices: slices.Clone(q.Allow),
		Detail:  map[string]any{"host": st.host, "question": q, "past": past},
	})
	if err != nil {
		return err
	}
	if ans.UsedDefault {
		if *skips >= 2 {
			return origErr
		}
		*skips++
		emitNoteStep(obs, "session.grants_skipped", "grants_skipped", GrantSkipNote(st.host, q, past))
		*a = client.AnswerGrants(*a, q, DenyAllGrants(q.Allow))
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	decisions := DenyAllGrants(q.Allow)
	for _, target := range ans.Values {
		if _, ok := decisions[target]; ok {
			decisions[target] = true
		}
	}
	remember := req.RememberGrants
	if remember == nil {
		remember = st.store.RememberGrantsContext
	}
	warn, err := remember(ctx, st.host, q.Repo, q.Hash, decisions)
	emitWarningStep(obs, "session.grant_answers_warning", "grant_answers", warn)
	if err != nil {
		return err
	}
	*a = client.AnswerGrants(*a, q, decisions)
	st.grantAnswers = st.grantAnswers.Answered(q, decisions)
	return nil
}

func handleSetupAsk(
	ctx context.Context,
	req CreateSessionRequest,
	st *createSessionState,
	q client.SetupQuestion,
	a *client.NewArgs,
	obs Observer,
) error {
	past := st.setupAnswers.Past(q)
	if q.Kept != "" {
		emitNoteStep(obs, "session.worktree_kept", "worktree_kept", fmt.Sprintf("On %s: %s", st.host, client.CleanPath(q.Kept)))
	}
	ans, err := obs.Ask(ctx, Question{
		Prompt: MustPrompt(PromptIDSetupScript),
		Text:   "Run it?",
		Need:   "an answer for the setup script of " + client.ShowPath(q.Repo),
		Target: q.Repo,
		Detail: map[string]any{"host": st.host, "question": q, "past": past},
	})
	if err != nil {
		return err
	}
	if ans.UsedDefault {
		emitNoteStep(obs, "session.setup_skipped", "setup_skipped", SetupSkipNote(st.host, q, past))
		a.Setup = api.SetupSkip
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	remember := req.RememberSetup
	if remember == nil {
		remember = st.store.RememberSetupContext
	}
	warn, err := remember(ctx, st.host, q.Repo, ans.Confirmed, q.Hash)
	emitWarningStep(obs, "session.setup_answers_warning", "setup_answers", warn)
	if err != nil {
		return err
	}
	*a = client.AnswerSetup(*a, q, ans.Confirmed)
	st.setupAnswers = st.setupAnswers.Answered(q, ans.Confirmed)
	return nil
}

// DenyAllGrants returns an answer map denying every proposed grant target.
func DenyAllGrants(allow []string) map[string]bool {
	out := make(map[string]bool, len(allow))
	for _, target := range allow {
		out[target] = false
	}
	return out
}

// FormatGrantTarget formats a proposed grant destination cleanly, showing both
// Unicode and ASCII labels for IDNs.
func FormatGrantTarget(raw string) string {
	clean := client.CleanLine(raw)
	dh := grant.FormatHost(clean)
	if dh.IsIDN && dh.Unicode != "" && dh.Unicode != dh.ASCII {
		return fmt.Sprintf("%s (%s)", dh.Unicode, dh.ASCII)
	}
	return clean
}

// GrantSkipNote builds the non-interactive note explaining why proposed
// repository grants were skipped.
func GrantSkipNote(host string, q client.GrantQuestion, past client.GrantPast) string {
	host = cleanShortHost(host)
	short := client.ShortGrantHash(q.Hash)
	shown := make([]string, len(q.Allow))
	for i, target := range q.Allow {
		shown[i] = FormatGrantTarget(target)
	}
	why := "you have not answered for this version on " + host
	if past == client.GrantChanged {
		why = "the file changed after you answered on " + host
	}
	return fmt.Sprintf("Skipping proposed network grants from %s (%s) in %s: %s (%s). Pass --allow to grant a host, or run in a terminal to answer.",
		client.ShowPath(q.File), short, client.ShowPath(q.Repo), strings.Join(shown, ", "), why)
}

// SetupSkipNote builds the non-interactive note explaining why a repository
// setup script was skipped.
func SetupSkipNote(host string, q client.SetupQuestion, past client.SetupPast) string {
	host = cleanShortHost(host)
	var why string
	switch past {
	case client.SetupChanged:
		why = "it changed after you trusted it on " + host
	case client.SetupUnchecked:
		why = "you trusted it on " + host + " before this version checked its content"
	case client.SetupNotTrusted:
		why = "you have not said that it may run on " + host
	}
	return fmt.Sprintf("Skipping the setup script of %s: %s. Pass --setup-script to run it.", client.ShowPath(q.Repo), why)
}

func cleanShortHost(host string) string {
	return api.CleanText(host, 200)
}
