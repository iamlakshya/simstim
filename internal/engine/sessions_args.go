package engine

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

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

func (e *Engine) buildNewArgsForStart(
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
		Cwd: e.store.RemotePath(req.Dir), MakeFolder: req.MakeFolder, Name: req.Name,
		Worktree: req.Worktree, Base: req.Base, Inline: req.Inline,
		Secrets: values, SecretBinds: secretBinds, ExposedSecrets: req.Expose, SSHKeys: sshKeyNames,
		Wall: wallPlan.Level, Downgrade: wallPlan.Downgraded,
		WallFloor: wallPlan.Floor, DowngradedFrom: wallPlan.DowngradedFrom,
		Preset: req.Preset, Profile: req.Profile, NetworkAllow: req.Allow, NetworkDeny: req.Deny,
		Image: req.Image, KeepSystem: req.KeepSystem, Docker: req.Docker, Task: req.Task,
		RemoveOnExit: req.RemoveOnExit, RemoveWaitAttach: req.RemoveWaitAttach,
		Need: needCopy, PlacedBy: req.PlacedBy, PlaceReason: req.PlaceReason,
	}, req.Terminal, settings)
	if req.CPUsSet {
		a.CPUs = req.CPUs
	}
	if req.MemorySet {
		a.MemoryMax = req.Memory
	}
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
		if a.GuestHome == "" {
			a.GuestHome = req.BaseArgs.GuestHome
		}
		if a.WorkspaceGuest == "" {
			a.WorkspaceGuest = req.BaseArgs.WorkspaceGuest
		}
		if a.GuestCwd == "" {
			a.GuestCwd = req.BaseArgs.GuestCwd
		}
		if a.GitUserName == "" {
			a.GitUserName = req.BaseArgs.GitUserName
		}
		if a.GitUserEmail == "" {
			a.GitUserEmail = req.BaseArgs.GitUserEmail
		}
	}
	return a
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
	lister, ok := connCap[sessionLister](conn)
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
