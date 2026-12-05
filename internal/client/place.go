package client

import (
	"context"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

// HostAuto is the reserved host word that asks for automatic host placement
// (isolation spec 14.10.1 and 14.10.5).
const HostAuto = "auto"

// DefaultHostEnv returns the environment variable that overrides the saved
// default host in hosts.toml for a single command or shell.
func DefaultHostEnv() string { return brand.Env("DEFAULT_HOST") }

// EffectiveDefaultHost returns the active default host name and its source:
// "env" (from DefaultHostEnv()), "config" (from hosts.toml's `default` key),
// or "" when unset.
func (s *Store) EffectiveDefaultHost() (value, source string, err error) {
	if v := strings.TrimSpace(s.Getenv(DefaultHostEnv())); v != "" {
		return v, "env", nil
	}
	def, err := s.LoadDefaultHost()
	if err != nil {
		return "", "", err
	}
	if v := strings.TrimSpace(def); v != "" {
		return v, "config", nil
	}
	return "", "", nil
}

// EffectiveDefaultHost delegates to the default Store.
func EffectiveDefaultHost() (value, source string, err error) {
	return DefaultStore().EffectiveDefaultHost()
}

// SaveDefaultHost writes or clears the top-level `default` key in hosts.toml
// atomically under the hosts file lock. A shared host cannot be the default
// (isolation spec 14.10.1, 14.14; CLI spec 5.3 exit code 5).
func (s *Store) SaveDefaultHost(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return stoppedBefore("save the default host", err)
	}
	unlock, err := s.lockHostsFile(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	hf, err := s.loadHostsFile()
	if err != nil {
		return err
	}
	want := strings.TrimSpace(name)
	if want == "" {
		hf.Default = ""
		return s.lockedSaveHostsFile(ctx, hf)
	}
	if strings.EqualFold(want, HostAuto) {
		hf.Default = HostAuto
		return s.lockedSaveHostsFile(ctx, hf)
	}
	h, err := findHostIn(hf.Hosts, want)
	if err != nil {
		return err
	}
	if IsSharedHost(h) {
		return sharedDefaultError(h)
	}
	hf.Default = h.Name
	return s.lockedSaveHostsFile(ctx, hf)
}

// SaveDefaultHost delegates to the default Store.
func SaveDefaultHost(ctx context.Context, name string) error {
	return DefaultStore().SaveDefaultHost(ctx, name)
}

func preservedDefaultHost(def string, hosts []Host) string {
	trimmed := strings.TrimSpace(def)
	if trimmed == "" || strings.EqualFold(trimmed, HostAuto) {
		return trimmed
	}
	for _, h := range hosts {
		if h.Name == trimmed {
			return trimmed
		}
	}
	return ""
}

func sharedDefaultError(h Host) error {
	return &UserError{
		Msg:  h.Name + " is a shared host, so it cannot be the default",
		Hint: fmt.Sprintf("Pick a non-shared host from %s host ls, or name %s explicitly when starting a session.", brand.Name, ShellQuote(h.Name)),
		Code: "shared_default",
		Kind: KindRefused,
	}
}

// ResolveHostOptions configures ResolveHost. Zero values read saved hosts, the
// default host from hosts.toml, DefaultHostEnv() and LoadLast() from disk/env.
type ResolveHostOptions struct {
	// Arg is the host word on the command line: a host name, "-", "auto", or
	// empty when no host was named.
	Arg string
	// Command is the CLI verb ("new" or "run") used in Try: hints. Defaults to "new".
	Command string
	// Agent names the agent for `run` hints when Command == "run".
	Agent string
	// Rule is an optional matched sandbox.host rule (from --set, profile or
	// repository layer, isolation spec 18.2). Takes precedence over RuleHost.
	Rule *MatchedHostRule
	// RuleHost is an optional single host chosen by a rule (sandbox.host, H19).
	RuleHost string
	// RuleSource describes the rule that chose RuleHost, when any.
	RuleSource string
	// Hosts, when non-nil (or HostsLoaded is true), bypasses reading hosts.toml.
	Hosts       []Host
	HostsLoaded bool
	// Default is used alongside Hosts when HostsLoaded or Hosts != nil.
	Default string
	// EnvSet overrides reading DefaultHostEnv() from the process environment.
	EnvSet     bool
	EnvDefault string
	// LastSet overrides calling LoadLast().
	LastSet bool
	Last    *LastSession
}

// ResolvedHost is the outcome of ResolveHost.
type ResolvedHost struct {
	Host       Host
	Candidates []Host // ordered candidates when a sandbox.host list matched
	Auto       bool
	Source     string // "arg", "last", "auto", "rule", "env", "default", "only"
	Reason     string
	RuleLabel  string // rule label when Source == "rule", e.g. "github.com/acme/*"
}

// ResolveHost picks the target host for `new`, `run` and the launcher in the
// single order of isolation spec 14.10.1, 18.2 and decision 0063:
//  1. Explicit host name, "-" (last attached session's saved host), or "auto".
//  2. Rule host (sandbox.host from narrowest layer, H19).
//  3. DefaultHostEnv() environment variable (refuses shared hosts).
//  4. Saved `default` in hosts.toml (refuses shared hosts).
//  5. The sole saved non-shared host.
//  6. Otherwise KindFailed (no_hosts) when no hosts are saved, or KindUsage
//     (no_default_host) listing the saved hosts and suggesting `host default`.
func (s *Store) ResolveHost(opts ResolveHostOptions) (ResolvedHost, error) {
	hosts, savedDefault, err := s.resolveHostInputs(opts)
	if err != nil {
		return ResolvedHost{}, err
	}
	if arg := strings.TrimSpace(opts.Arg); arg != "" {
		return s.resolveExplicitHost(hosts, arg, opts)
	}
	if opts.Rule != nil {
		return resolveMatchedHostRule(hosts, *opts.Rule)
	}
	if rule := strings.TrimSpace(opts.RuleHost); rule != "" {
		return resolveRuleHost(hosts, rule, opts.RuleSource)
	}
	if envVal := s.resolveEnvDefault(opts); envVal != "" {
		return resolveDefaultCandidate(hosts, envVal, "env", DefaultHostEnv()+"="+fmt.Sprintf("%q", envVal),
			brand.Name+" host ls, or unset "+DefaultHostEnv())
	}
	if def := strings.TrimSpace(savedDefault); def != "" {
		return resolveDefaultCandidate(hosts, def, "default", fmt.Sprintf("default host %q in hosts.toml", def),
			brand.Name+" host default --clear, or "+brand.Name+" host ls")
	}
	return resolveFallbackHost(hosts, opts)
}

// ResolveHost delegates to the default Store.
func ResolveHost(opts ResolveHostOptions) (ResolvedHost, error) {
	return DefaultStore().ResolveHost(opts)
}

func (s *Store) resolveHostInputs(opts ResolveHostOptions) ([]Host, string, error) {
	if opts.HostsLoaded || opts.Hosts != nil {
		return opts.Hosts, opts.Default, nil
	}
	return s.LoadHostsWithDefault()
}

func (s *Store) resolveEnvDefault(opts ResolveHostOptions) string {
	if opts.EnvSet {
		return strings.TrimSpace(opts.EnvDefault)
	}
	return strings.TrimSpace(s.Getenv(DefaultHostEnv()))
}

func (s *Store) resolveExplicitHost(hosts []Host, arg string, opts ResolveHostOptions) (ResolvedHost, error) {
	if arg == "-" {
		return s.resolveLastHost(hosts, opts)
	}
	if strings.EqualFold(arg, HostAuto) {
		return ResolvedHost{Auto: true, Source: HostAuto}, nil
	}
	h, err := findHostIn(hosts, arg)
	if err != nil {
		return ResolvedHost{}, err
	}
	return ResolvedHost{Host: h, Source: "arg"}, nil
}

func (s *Store) resolveLastHost(hosts []Host, opts ResolveHostOptions) (ResolvedHost, error) {
	var last LastSession
	var ok bool
	if opts.LastSet {
		if opts.Last != nil {
			last, ok = *opts.Last, true
		}
	} else {
		last, ok = s.LoadLast()
	}
	if !ok || strings.TrimSpace(last.Host) == "" {
		return ResolvedHost{}, &UserError{
			Msg:  "no session has been attached yet",
			Hint: brand.Name + " host ls",
			Code: "no_last_session",
			Kind: KindNotFound,
		}
	}
	h, err := findHostIn(hosts, last.Host)
	if err != nil {
		return ResolvedHost{}, &UserError{
			Msg:  fmt.Sprintf("the last session was on %q, which is no longer a saved host", last.Host),
			Hint: brand.Name + " host ls",
			Code: "host_not_found",
			Kind: KindNotFound,
		}
	}
	return ResolvedHost{Host: h, Source: "last", Reason: "host of the last attached session"}, nil
}

func resolveMatchedHostRule(hosts []Host, matched MatchedHostRule) (ResolvedHost, error) {
	if matched.Rule.Auto {
		return ResolvedHost{
			Auto:      true,
			Source:    "rule",
			Reason:    matched.FromPhrase(),
			RuleLabel: matched.Label,
		}, nil
	}
	cands := make([]Host, 0, len(matched.Rule.Hosts))
	for _, name := range matched.Rule.Hosts {
		h, err := findHostIn(hosts, name)
		if err != nil {
			return ResolvedHost{}, HostUnknownRuleError(matched.Label, name)
		}
		cands = append(cands, h)
	}
	return ResolvedHost{
		Host:       cands[0],
		Candidates: cands,
		Source:     "rule",
		Reason:     matched.FromPhrase(),
		RuleLabel:  matched.Label,
	}, nil
}

func resolveRuleHost(hosts []Host, rule, ruleSource string) (ResolvedHost, error) {
	if strings.EqualFold(rule, HostAuto) {
		return ResolvedHost{Auto: true, Source: "rule", Reason: ruleSource}, nil
	}
	h, err := findHostIn(hosts, rule)
	if err != nil {
		return ResolvedHost{}, err
	}
	return ResolvedHost{Host: h, Candidates: []Host{h}, Source: "rule", Reason: ruleSource}, nil
}

func resolveDefaultCandidate(hosts []Host, name, source, label, missingHint string) (ResolvedHost, error) {
	if strings.EqualFold(name, HostAuto) {
		return ResolvedHost{Auto: true, Source: source}, nil
	}
	h, err := findHostIn(hosts, name)
	if err != nil {
		return ResolvedHost{}, &UserError{
			Msg:  label + " is not a saved host",
			Hint: missingHint,
			Code: "host_not_found",
			Kind: KindNotFound,
		}
	}
	if IsSharedHost(h) {
		return ResolvedHost{}, sharedDefaultError(h)
	}
	return ResolvedHost{Host: h, Source: source}, nil
}

func resolveFallbackHost(hosts []Host, opts ResolveHostOptions) (ResolvedHost, error) {
	if len(hosts) == 0 {
		return ResolvedHost{}, &UserError{
			Msg:  "no hosts yet",
			Hint: brand.Name + " setup, or " + brand.Name + " host add <name> <user@host>",
			Code: "no_hosts",
			Kind: KindFailed,
		}
	}
	var nonShared []Host
	for _, h := range hosts {
		if !IsSharedHost(h) {
			nonShared = append(nonShared, h)
		}
	}
	if len(nonShared) == 1 {
		return ResolvedHost{Host: nonShared[0], Source: "only"}, nil
	}
	return ResolvedHost{}, noDefaultHostError(hosts, nonShared, opts)
}

func noDefaultHostError(hosts, nonShared []Host, opts ResolveHostOptions) error {
	msg := fmt.Sprintf("name a host: you have %d hosts and no default", len(hosts))
	if len(nonShared) == 0 {
		names := make([]string, len(hosts))
		for i, h := range hosts {
			names[i] = h.Name
		}
		msg = fmt.Sprintf("name a host: your saved hosts are shared (%s), so none is the default", strings.Join(names, ", "))
	}
	first := hosts[0].Name
	if len(nonShared) > 0 {
		first = nonShared[0].Name
	}
	quoted := "<host>"
	if ValidHostName(first) {
		quoted = ShellQuote(first)
	}
	hint := noDefaultStartCmd(opts, quoted)
	if len(nonShared) > 0 {
		hint = fmt.Sprintf("%s, or set one: %s host default %s", hint, brand.Name, quoted)
	}
	return &UserError{Msg: msg, Hint: hint, Code: "no_default_host", Kind: KindUsage}
}

func noDefaultStartCmd(opts ResolveHostOptions, quotedHost string) string {
	if opts.Command == "run" {
		agent := opts.Agent
		if agent == "" {
			agent = "<agent>"
		}
		return fmt.Sprintf("%s run --host %s %s", brand.Name, quotedHost, agent)
	}
	return fmt.Sprintf("%s new %s", brand.Name, quotedHost)
}
