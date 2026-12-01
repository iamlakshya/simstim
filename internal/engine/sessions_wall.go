package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// SessionConn is the minimal host-connection contract needed to create a
// session (decision 0066). Both *client.Conn and launcher/test connections
// satisfy it directly.
type SessionConn interface {
	NewSession(ctx context.Context, a client.NewArgs) (*client.Session, error)
	Close()
}

// RawClientConnProvider may be implemented by adapter wrappers around
// *client.Conn so the engine can access full bridge features (such as policy
// drain, runtime upgrades, image pinning and deferred SFTP staging).
type RawClientConnProvider interface {
	RawClientConn() *client.Conn
}

type sessionLister interface {
	Sessions(context.Context) ([]client.Session, error)
}

type agentChecker interface {
	AgentChecks(context.Context) ([]api.AgentCheck, error)
}

type capWallProber interface {
	HasFeature(string) bool
	CapProbe(context.Context, string) (api.CapProbe, error)
}

func clientConnOf(conn SessionConn) *client.Conn {
	if conn == nil {
		return nil
	}
	if cc, ok := conn.(*client.Conn); ok {
		return cc
	}
	if p, ok := conn.(RawClientConnProvider); ok {
		return p.RawClientConn()
	}
	return nil
}

// Terminal carries the caller's terminal geometry and identity so the engine
// never calls term.GetSize or reads process TERM environment variables
// (decision 0066, api-architecture 4.4).
type Terminal struct {
	Cols               int
	Rows               int
	Term               string
	ColorTerm          string
	TermProgram        string
	TermProgramVersion string
	// SecretTTY reports whether a password manager command may interact with
	// the caller's terminal (stdin and stderr are terminals and input is on).
	SecretTTY bool
}

// ApplyTerminalArgs populates terminal dimensions, identity and inline mode on
// a from term and settings without reading process environment variables.
func ApplyTerminalArgs(a client.NewArgs, term Terminal, s client.Settings) client.NewArgs {
	if term.Term != "" {
		a.Term = term.Term
	}
	if term.ColorTerm != "" {
		a.ColorTerm = term.ColorTerm
	}
	if term.TermProgram != "" {
		a.TermProgram = term.TermProgram
	}
	if term.TermProgramVersion != "" {
		a.TermProgramVersion = term.TermProgramVersion
	}
	if term.Cols > 0 {
		a.Cols = term.Cols
	}
	if term.Rows > 0 {
		a.Rows = term.Rows
	}
	a.Inline = a.Inline || s.Agents.Inline
	return a
}

// DowngradePrompt carries the details needed by an interactive UI (such as the
// launcher's downgrade confirmation sheet) when ReturnQuestions is set and the
// requested wall level falls below the host's floor.
type DowngradePrompt struct {
	Host   string
	Floor  string
	From   string
	Want   string
	Shared bool
}

func buildNewArgsForStart(
	req StartSessionRequest,
	settings client.Settings,
	wallPlan client.WallPlan,
	sshKeyNames []string,
	values map[string]api.Secret,
	secretBinds map[string]api.SecretBind,
) client.NewArgs {
	var needCopy *api.Need
	if req.Need != nil {
		cp := *req.Need
		needCopy = &cp
	} else if req.AutoCandidate != nil {
		need := req.AutoCandidate.Need
		if need.Memory == 0 && need.MinLevel == "" && req.AutoBaseNeed != nil {
			need = *req.AutoBaseNeed
		}
		needCopy = &need
	}
	a := ApplyTerminalArgs(client.NewArgs{
		Agent: req.Agent, AgentArgs: req.AgentArgs, Continue: req.Continue,
		Cwd: client.RemotePath(req.Dir), MakeFolder: req.MakeFolder, Name: req.Name,
		Worktree: req.Worktree, Base: req.Base, Inline: req.Inline,
		Secrets: values, SecretBinds: secretBinds, ExposedSecrets: req.Expose, SSHKeys: sshKeyNames,
		Wall: wallPlan.Level, Downgrade: wallPlan.Downgraded,
		WallFloor: wallPlan.Floor, DowngradedFrom: wallPlan.DowngradedFrom,
		Preset: req.Preset, Profile: req.Profile, NetworkAllow: req.Allow, NetworkDeny: req.Deny,
		Image: req.Image, KeepSystem: req.KeepSystem, Docker: req.Docker, Task: req.Task,
		RemoveOnExit: req.RemoveOnExit, RemoveWaitAttach: req.RemoveWaitAttach,
		Need: needCopy, PlacedBy: req.PlacedBy, PlaceReason: req.PlaceReason,
	}, req.Terminal, settings)
	if req.BaseArgs != nil {
		if a.Setup == "" {
			a.Setup = req.BaseArgs.Setup
		}
		a.SetupTrust = maps.Clone(req.BaseArgs.SetupTrust)
		a.SetupHashes = maps.Clone(req.BaseArgs.SetupHashes)
		a.GrantHash = req.BaseArgs.GrantHash
		a.GrantAnswers = maps.Clone(req.BaseArgs.GrantAnswers)
		if len(req.BaseArgs.GrantTrust) > 0 {
			gt := make(map[string]client.GrantRecord, len(req.BaseArgs.GrantTrust))
			for repo, rec := range req.BaseArgs.GrantTrust {
				gt[repo] = client.GrantRecord{Hash: rec.Hash, Answers: maps.Clone(rec.Answers)}
			}
			a.GrantTrust = gt
		}
		if !a.MakeFolder {
			a.MakeFolder = req.BaseArgs.MakeFolder
		}
	}
	return a
}

func resolveWallWithMemoProbe(
	ctx context.Context,
	conn SessionConn,
	h client.Host,
	settings client.Settings,
	flagWall string,
	downgrade bool,
	returnPrompt bool,
	probeOverride func(context.Context) (string, error),
) (client.WallPlan, *DowngradePrompt, error) {
	var probed bool
	var probedLvl string
	var probedErr error
	probe := func() (string, error) {
		if !probed {
			probedLvl, probedErr = probeSessionWallFloor(ctx, conn, probeOverride)
			probed = true
		}
		return probedLvl, probedErr
	}
	plan, err := client.ResolveWallByName(h, settings, flagWall, downgrade, probe)
	if err != nil && returnPrompt {
		var ue *client.UserError
		if errors.As(err, &ue) && ue.Code == "wall_floor" {
			if dp, derr := client.ResolveWallByName(h, settings, flagWall, true, probe); derr == nil {
				return client.WallPlan{}, &DowngradePrompt{
					Host:   h.Name,
					Floor:  dp.Floor,
					From:   dp.DowngradedFrom,
					Want:   dp.Level,
					Shared: client.IsSharedHost(h),
				}, nil
			}
		}
	}
	return plan, nil, err
}

func probeSessionWallFloor(ctx context.Context, conn SessionConn, override func(context.Context) (string, error)) (string, error) {
	if override != nil {
		return override(ctx)
	}
	if cc := clientConnOf(conn); cc != nil {
		return client.ProbeConnWallFloor(ctx, cc)
	}
	if wp, ok := conn.(capWallProber); ok {
		if !wp.HasFeature("sandbox") {
			return api.LevelNone, nil
		}
		p, err := wp.CapProbe(ctx, "")
		if err != nil {
			return api.LevelNone, err
		}
		nowName, _ := api.LevelsFor(p, api.RuntimeStatus{})
		if nowName == "" {
			return api.LevelNone, nil
		}
		return nowName, nil
	}
	return api.LevelProcess, nil
}

func prepareSessionImage(ctx context.Context, conn *client.Conn, settings client.Settings, wallLevel, inSession string, a *client.NewArgs, obs Observer) error {
	if conn == nil || inSession != "" || wallLevel == "" || wallLevel == api.LevelNone || wallLevel == "plain" || strings.TrimSpace(a.Image) == "" {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	pin, err := conn.PrepareSessionImage(pctx, settings, a.Image)
	if err != nil {
		return err
	}
	if pin.NewlyPinned {
		emitSayStep(obs, "session.image_pinned", fmt.Sprintf("Pinned %s to %s.", pin.Ref, shortDigest(pin.Digest)))
	}
	pin.ApplyToNewArgs(a)
	return nil
}

func applyInSession(ctx context.Context, conn SessionConn, hostName string, req StartSessionRequest, a *client.NewArgs) error {
	var (
		inID string
		err  error
	)
	if req.ResolveInSession != nil {
		inID, err = req.ResolveInSession(ctx, clientConnOf(conn), hostName, req.In)
	} else {
		inID, err = resolveInSessionRef(ctx, conn, hostName, req.In)
	}
	if err != nil {
		return err
	}
	a.In = inID
	a.Cwd = ""
	if len(a.Argv) > 0 && !req.AgentExplicit {
		a.Agent = ""
	}
	return nil
}

func resolveInSessionRef(ctx context.Context, conn SessionConn, hostName, raw string) (string, error) {
	ref := strings.TrimSpace(raw)
	if h, rest, ok := strings.Cut(ref, "/"); ok {
		if h != hostName {
			restTrim := strings.TrimSpace(rest)
			hint := fmt.Sprintf("Pass a session name or ID on %s.", safeHostHintArg(hostName))
			if restTrim != "" && !strings.HasPrefix(restTrim, "-") && client.ValidHostName(hostName) {
				hint = fmt.Sprintf("%s new %s --in %s", brand.Name, client.ShellQuote(hostName), client.ShellQuote(restTrim))
			}
			return "", &client.UserError{
				Msg:  fmt.Sprintf("--in %q names host %q, not %q", raw, h, hostName),
				Hint: hint,
				Code: "host_mismatch",
				Kind: client.KindUsage,
			}
		}
		ref = strings.TrimSpace(rest)
	}
	if ref == "" {
		return "", &Error{
			Code:    "bad_value",
			Kind:    client.KindUsage,
			Message: fmt.Sprintf("--in %q is missing a session name or ID", raw),
			Try:     Try{Text: "Pass a session name or ID on " + safeHostHintArg(hostName) + "."},
		}
	}
	lister, ok := conn.(sessionLister)
	if !ok {
		if api.ValidSessionID(ref) {
			return ref, nil
		}
		return "", &Error{
			Code:    "unsupported",
			Kind:    client.KindFailed,
			Message: "host connection does not support listing sessions to resolve --in",
			Try:     Try{Text: "Pass an immutable session ID or connect to a live host helper."},
		}
	}
	list, err := lister.Sessions(ctx)
	if err != nil {
		return "", err
	}
	s, err := findSessionInList(list, ref, hostName)
	if err != nil {
		return "", err
	}
	return s.ID, nil
}

func shortDigest(digest string) string {
	d := strings.TrimPrefix(digest, "sha256:")
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

func emitWallNoticeSteps(obs Observer, plan client.WallPlan) {
	if plan.UnpinnedNotice != "" {
		emitNoteStep(obs, "session.wall_unpinned", "wall_unpinned", plan.UnpinnedNotice)
	}
	if plan.RaisedNotice != "" {
		emitNoteStep(obs, "session.wall_raised", "wall_raised", plan.RaisedNotice)
	}
}

func emitNoteStep(obs Observer, id, noteCode, msg string) {
	obs.Step(Step{
		ID:      id,
		State:   StepWarn,
		Message: msg,
		Detail:  map[string]any{"note_code": noteCode},
	})
}

func emitWarningStep(obs Observer, id, warningCode string, warn *client.UserError) {
	if warn == nil {
		return
	}
	obs.Step(Step{
		ID:      id,
		State:   StepWarn,
		Message: warn.Msg,
		Detail:  map[string]any{"warning_code": warningCode, "try": warn.Hint},
	})
}

func emitSayStep(obs Observer, id, msg string) {
	obs.Step(Step{
		ID:      id,
		State:   StepDone,
		Message: msg,
		Detail:  map[string]any{"say": true},
	})
}

// stepLineWriter adapts an io.Writer (for client progress streams such as
// PrepareSeeds and UpgradeRuntimeOnUse) into Observer.Step notifications so
// internal/engine never writes to os.Stderr.
type stepLineWriter struct {
	obs    Observer
	id     string
	buf    []byte
	rawSay bool
}

func newStepLineWriter(obs Observer, id string, rawSay bool) io.Writer {
	return &stepLineWriter{obs: SafeObserver(obs), id: id, rawSay: rawSay}
}

func (w *stepLineWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		idx := -1
		for i, b := range w.buf {
			if b == '\n' {
				idx = i
				break
			}
		}
		if idx < 0 {
			break
		}
		line := strings.TrimRight(string(w.buf[:idx]), "\r")
		w.buf = w.buf[idx+1:]
		detail := map[string]any{"raw_line": true}
		if w.rawSay {
			detail["say"] = true
		}
		w.obs.Step(Step{
			ID:      w.id,
			State:   StepRunning,
			Message: line,
			Detail:  detail,
		})
	}
	return len(p), nil
}
