package cli

import (
	"context"
	"errors"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// extractSetHostRule returns the winning sandbox.host value from --set flags
// (if any), validated through client.ApplySetOverride.
func extractSetHostRule(sets []string) (any, error) {
	var tmp api.Layer
	var set bool
	for _, expr := range sets {
		key, _, ok := strings.Cut(expr, "=")
		if !ok || strings.ToLower(strings.TrimSpace(key)) != "sandbox.host" {
			continue
		}
		if err := client.ApplySetOverride(&tmp, expr); err != nil {
			return nil, err
		}
		set = true
	}
	if !set || tmp.Sandbox == nil || len(tmp.Sandbox.Host) == 0 {
		return nil, nil
	}
	if len(tmp.Sandbox.Host) == 1 {
		return tmp.Sandbox.Host[0], nil
	}
	return tmp.Sandbox.Host, nil
}

// resolveNewHostTarget resolves the target host(s) for `new` in isolation spec
// 18.2 order: explicit host / "-" / "auto", then sandbox.host rule (--set,
// profile, matching laptop repository sections from first --seed or cwd), then
// env default, saved default, or sole non-shared host.
func resolveNewHostTarget(cmd *cobra.Command, hostArg string, o newOpts, rawSettings client.Settings) (client.ResolvedHost, error) {
	var rulePtr *client.MatchedHostRule
	if strings.TrimSpace(hostArg) == "" {
		setHost, err := extractSetHostRule(o.sets)
		if err != nil {
			return client.ResolvedHost{}, err
		}
		ctx := context.Background()
		if cmd != nil && cmd.Context() != nil {
			ctx = cmd.Context()
		}
		repoOrigin := ""
		if len(rawSettings.Repos) > 0 {
			repoOrigin, err = client.ResolveLaptopRepoOrigin(ctx, o.resources.seedDirs, ".")
			if err != nil {
				return client.ResolvedHost{}, err
			}
		}
		matched, hasRule, err := client.ResolveHostRule(rawSettings, repoOrigin, o.profile, setHost)
		if err != nil {
			return client.ResolvedHost{}, err
		}
		if hasRule {
			rulePtr = &matched
		}
	}
	return storeOf(cmd).ResolveHost(client.ResolveHostOptions{
		Arg:     hostArg,
		Command: "new",
		Rule:    rulePtr,
	})
}

func printHostRuleAttribution(cmd *cobra.Command, asJSON bool, passed []client.HostPassOver, hostName, source, reason string) {
	if asJSON {
		return
	}
	if len(passed) > 0 {
		say(cmd, "%s\n", client.FormatPassOverNotice(passed, hostName))
	}
	if source == "rule" && reason != "" {
		say(cmd, "%s, %s.\n", shown(hostName), shown(reason))
	}
}

func runNewOnCandidates(cmd *cobra.Command, m parsedNewMode, o newOpts, settings, rawSettings client.Settings) error {
	req, err := buildCLIStartRequest(cmd, m.host, settings, rawSettings, m, o, nil, nil)
	if err != nil {
		return err
	}
	eng := appFrom(cmd).engine
	obs := sessionObserver(cmd)
	meta := engine.CandidateRuleMeta{
		Candidates: m.candidates,
		Source:     m.hostSource,
		Reason:     m.hostReason,
		RuleLabel:  m.ruleLabel,
	}
	var (
		runPrepared func(*engine.PreparedSessionStart, func()) (bool, error)
		execHost    client.Host
		execSess    *client.Session
		execArgs    client.NewArgs
	)
	if m.countMode {
		runPrepared = func(prep *engine.PreparedSessionStart, onAdmitted func()) (bool, error) {
			return runNewCount(cmd, eng, prep, o, obs, onAdmitted)
		}
	} else if m.nonTTYExec {
		runPrepared = func(prep *engine.PreparedSessionStart, onAdmitted func()) (bool, error) {
			started, serr := eng.StartPreparedSession(cmd.Context(), prep, applyNonTTYExecPlaceholderArgs, obs)
			if serr != nil {
				return false, serr
			}
			onAdmitted()
			execHost, execSess, execArgs = started.Host, started.Session, started.ResolvedArgs
			return true, nil
		}
	}
	started, err := eng.StartSessionOnCandidates(cmd.Context(), req, meta, runPrepared, obs)
	if err != nil {
		return err
	}
	if m.nonTTYExec {
		return finishNewNonTTYExec(cmd, execHost, execSess, execArgs, m.userArgv, o.rm)
	}
	if m.countMode {
		return nil
	}
	return finishNewSingle(cmd, started.Host, started.Session, o)
}

func resolveAgentHostRule(cmd *cobra.Command, hostFlag string, rawSettings *client.Settings) (*client.MatchedHostRule, error) {
	if strings.TrimSpace(hostFlag) != "" {
		return nil, nil
	}
	var raw client.Settings
	if rawSettings != nil {
		raw = *rawSettings
	} else {
		var err error
		raw, err = storeOf(cmd).LoadSettingsRawStrict()
		if err != nil {
			return nil, err
		}
	}
	cwd, err := agentGetwd()
	if err != nil || strings.TrimSpace(cwd) == "" {
		cwd = "."
	}
	ctx := context.Background()
	if cmd != nil && cmd.Context() != nil {
		ctx = cmd.Context()
	}
	repoOrigin := ""
	if len(raw.Repos) > 0 {
		repoOrigin, err = client.ResolveLaptopRepoOrigin(ctx, nil, cwd)
		if err != nil {
			return nil, err
		}
	}
	matched, hasRule, err := client.ResolveHostRule(raw, repoOrigin, "", nil)
	if err != nil {
		return nil, err
	}
	if !hasRule {
		return nil, nil
	}
	return &matched, nil
}

// resolveAgentTargetRes picks the target host through client.ResolveHost
// (decision 0063, isolation spec 14.10.1 and 18.2).
func resolveAgentTargetRes(cmd *cobra.Command, agentKind, host string) (client.ResolvedHost, error) {
	return resolveAgentTargetResWithSettings(cmd, agentKind, host, nil)
}

func resolveAgentTargetResWithSettings(cmd *cobra.Command, agentKind, host string, rawSettings *client.Settings) (client.ResolvedHost, error) {
	trimmed := strings.TrimSpace(host)
	rulePtr, err := resolveAgentHostRule(cmd, trimmed, rawSettings)
	if err != nil {
		return client.ResolvedHost{}, err
	}
	res, err := storeOf(cmd).ResolveHost(client.ResolveHostOptions{
		Arg:     trimmed,
		Command: "run",
		Agent:   agentKind,
		Rule:    rulePtr,
	})
	if err != nil {
		if trimmed != "" {
			return client.ResolvedHost{}, fromFlag(err, "host")
		}
		var ue *client.UserError
		if errors.As(err, &ue) && ue.Code == "no_hosts" && agentHostGOOS() == "darwin" {
			h, merr := offerLocalMacHost(cmd, agentKind)
			return client.ResolvedHost{Host: h}, merr
		}
		return client.ResolvedHost{}, err
	}
	return res, nil
}

func startAgentFolderCandidates(
	cmd *cobra.Command,
	res client.ResolvedHost,
	settings, rawSettings client.Settings,
	a agents.Agent,
	laptopDir, wallLevel, setupMode string,
	continueConv bool,
	agentArgs []string,
) (client.Host, *client.Session, error) {
	hooks := localHooksFor(cmd)
	if hooks.PrepareMirror == nil {
		hooks.PrepareMirror = defaultPrepareLocalMirror
	}
	engHooks := hooks.toEngine(cmd)
	ctx := context.Background()
	if cmd != nil && cmd.Context() != nil {
		ctx = cmd.Context()
	}
	started, err := appFrom(cmd).engine.StartAgentFolderSessionCandidates(ctx, engine.AgentFolderSessionRequest{
		Host:            res.Host,
		Settings:        settings,
		RawSettings:     &rawSettings,
		Agent:           a,
		LaptopDir:       laptopDir,
		DefaultName:     defaultCountBase(laptopDir, a.Kind),
		WallLevel:       wallLevel,
		SetupMode:       setupMode,
		Continue:        continueConv,
		AgentArgs:       agentArgs,
		Terminal:        terminalInfo(cmd),
		Interactive:     prompts(cmd).on,
		Hooks:           &engHooks,
		RuntimeManifest: runtimeManifestFunc,
	}, engine.CandidateRuleMeta{
		Candidates: res.Candidates,
		Source:     res.Source,
		Reason:     res.Reason,
		RuleLabel:  res.RuleLabel,
	}, sessionObserver(cmd))
	if err != nil {
		return client.Host{}, nil, err
	}
	return started.Host, started.Session, nil
}
