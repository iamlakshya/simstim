// Package agents is the product's knowledge of each agent CLI, kept as data.
//
// Nothing else in the code base branches on an agent's name. To support a new agent,
// add a row here.
package agents

import (
	"maps"
	"slices"
	"strings"
)

// Agent describes one agent CLI.
type Agent struct {
	Kind     string   `json:"kind"`
	Title    string   `json:"title"`
	Binaries []string `json:"binaries"`
	// Launch is the argv to start a new session. {session_uuid} is replaced.
	Launch []string `json:"launch"`
	// SessionIDFlag is the flag in Launch paired with "{session_uuid}" (for
	// example "--session-id") that the host omits when extra agent arguments
	// already select or resume a conversation via SessionSelectFlags.
	SessionIDFlag string `json:"session_id_flag,omitempty"`
	// SessionSelectFlags lists CLI flags (for example "--resume", "-r",
	// "--continue", "-c", "--session-id") that select or resume a conversation
	// when passed in extra agent arguments.
	SessionSelectFlags []string `json:"session_select_flags,omitempty"`
	// Resume, Fork and Continue are used to respawn after a host reboot or to
	// fork a session's conversation. {agent_session_id} is replaced. Where the
	// agent takes the ID as a positional argument and accepts "--" before it,
	// Resume and Fork have "--" there. The hooks' and the inline mode's
	// arguments then go before the "--".
	Resume   []string `json:"resume,omitempty"`
	Fork     []string `json:"fork,omitempty"`
	Continue []string `json:"continue,omitempty"`
	// IDCapture says how we learn the agent's own session ID:
	// "choose" (we pass it), "hook", "scan" or "none".
	IDCapture string `json:"id_capture"`
	// Hooks are extra arguments that make the agent report its status and session
	// ID to the holder. {hook} is replaced by the command that forwards an event.
	Hooks []string `json:"hooks,omitempty"`
	// HookRules maps agent-specific hook event payloads (such as Codex's notify
	// callback) to holder status and conversation-ID updates.
	HookRules []HookEventRule `json:"hook_rules,omitempty"`
	// IDPattern is a regular expression for the agent's own session ID. An ID
	// enters a resume command only when it matches. The host checks it when a
	// hook reports it, and again before each resume, so it also checks an ID
	// that an older helper saved. An ID that the host chose itself (IDSource
	// "chosen") needs no match. Without a pattern, the host keeps no other ID.
	IDPattern string `json:"id_pattern,omitempty"`
	// DangerFlags are arguments that turn the agent's own approvals off. The
	// host refuses a command with one unless the user typed that argument:
	// the same argument, with the same values, in the session's own command.
	// "--flag" is a switch. "--flag=*" takes one value, any value.
	// "--flag=a|b" takes one value and counts only with one of these, and
	// "--flag!=a|b" with any value but these. "--flag=..." takes a list of
	// values, up to the next argument that starts with "-". A value is joined
	// with "=", joined to a short flag, or the next argument. The value "{}"
	// stands for a JSON object (danger.go).
	DangerFlags []string `json:"danger_flags,omitempty"`
	// DangerText is text that makes any argument dangerous, such as
	// "bypassPermissions" inside a --settings value. The host checks it as it
	// checks DangerFlags. It checks the argument as written, and the keys and
	// strings that it decodes to: a JSON object, or a key=value override
	// whose value is TOML. "key!=a|b" is that key with any value but these,
	// and "key=*" is that key with any value (danger.go).
	DangerText []string `json:"danger_text,omitempty"`
	// Support says how much the project promises for this agent.
	Support Support `json:"support"`
	// Inline is how to start the agent in its inline mode, where it draws in
	// the terminal's normal screen, so the terminal keeps its scrollback. An
	// agent that draws full screen (on the alternate screen) keeps its own
	// scrollback instead. Empty when the agent has no such mode.
	Inline Inline `json:"inline,omitzero"`
	// Memory is the least memory that the agent's own docs ask a machine to
	// have, in bytes, or 0 when they name none. It is a system requirement,
	// not a size for one process. The host doctor warns when a host has less.
	// In October 2026, the docs of opencode and Antigravity CLI named none.
	Memory int64 `json:"memory,omitempty"`
	// InstallDirs are folders under the home that hold the agent's files.
	// Process walls mount them read-only and the agents disk copies them into
	// microvm sandboxes.
	InstallDirs []string `json:"install_dirs,omitempty"`
	// StateDirs are relative folders under the guest home kept across sandbox
	// stops so conversations can resume without keeping shell startup scripts
	// or hooks (isolation spec 7.1).
	StateDirs []string `json:"state_dirs,omitempty"`
	// RefusedPersistPaths lists relative files under the guest home that run
	// hooks or executable configuration when this agent starts, so they must
	// not persist across sandbox starts via [sandbox] keep, StateDirs or
	// sandbox.caches (isolation spec 6.11, 7.1).
	RefusedPersistPaths []string `json:"refused_persist_paths,omitempty"`
	// ProjectFiles lists repository-relative file or folder patterns that can
	// direct this agent when opened on the laptop (isolation spec 7.1).
	ProjectFiles []string `json:"project_files,omitempty"`
	// Setup is how to install the agent and log in for unwalled sessions (setup.go).
	Setup *Setup `json:"setup,omitempty"`
	// Release pins the agent's verified upstream release (version, URLs, SHA-256
	// and optional SRI integrity) for walled sessions (decision 0061, releases.toml).
	Release *Release `json:"release,omitempty"`
	// Egress lists the hosts the agent needs: its model API and its login.
	// The locked preset allows these on port 443 and nothing else. An entry
	// with a path, such as "api.github.com/copilot_internal/", makes the host
	// intercepted and allows only that path: a trailing "/" allows every path
	// below it, and a path without one allows that exact path only (spec 8.6).
	// Model API hosts listed in ModelGuard are served only through the model gateway.
	Egress []string `json:"egress,omitempty"`
	// ProxyEnv are extra variables that make the agent use HTTPS_PROXY.
	ProxyEnv map[string]string `json:"proxy_env,omitempty"`
	// SandboxEnv are extra variables set in walled sessions (for example to
	// disable background self-updaters when binaries come read-only from the
	// host or agents disk; question 21).
	SandboxEnv map[string]string `json:"-"`
	// CAEnv names variables that point the agent at the session's CA file (spec 8.6).
	CAEnv []string `json:"ca_env,omitempty"`
	// Secrets binds the agent's credential variables to hosts and headers (spec 8.6).
	Secrets []SecretBinding `json:"secrets,omitempty"`
	// ModelGateway configures the plain-HTTP gateway route that keeps model
	// credentials outside the sandbox (decision 0053, spec 7.2 and 7.3).
	ModelGateway *ModelGateway `json:"model_gateway,omitempty"`
	// ModelGuard lists the wire format, hosts, paths and tool types allowed on
	// the agent's model API route (spec 7.2 and 8.6).
	ModelGuard *ModelGuard `json:"model_guard,omitempty"`
	// SubscriptionGateway configures a subscription OAuth gateway route
	// (such as Codex's ChatGPT sign-in) where the trusted egress process injects
	// and refreshes OAuth tokens while the sandbox sees only a placeholder
	// (decision 0059, spec 7.3 and question 72).
	SubscriptionGateway *SubscriptionGateway `json:"subscription_gateway,omitempty"`
	// SettingsMirror lists non-secret user configuration files and folders under
	// the laptop's home directory mirrored into a local-feel sandbox and
	// refreshed on each start (decision 0061). Credentials are never listed.
	SettingsMirror *SettingsMirror `json:"settings_mirror,omitempty"`
	// Conversations describes where per-project conversation files live under
	// the user's home directory so `run --continue` can carry a local
	// conversation into a session and `pull` can bring it back (decision 0067).
	Conversations *ConversationMirror `json:"conversations,omitempty"`
	// IsShell marks the general-purpose shell row in the agent table so callers
	// resolve interactive shell commands from table data rather than branching
	// on agent kind names.
	IsShell bool `json:"is_shell,omitempty"`
	// ChildSuffix is the short suffix used when naming a child session of this
	// agent inside a sandbox (for example "sh" for shell). Empty defaults to Kind.
	ChildSuffix string `json:"child_suffix,omitempty"`
}

// ChildNameSuffix returns the short suffix used when naming a child session
// for this agent inside a sandbox, falling back to Kind when ChildSuffix is empty.
func (a Agent) ChildNameSuffix() string {
	if a.ChildSuffix != "" {
		return a.ChildSuffix
	}
	return a.Kind
}

// Conversation layout identifiers for ConversationMirror.Layout.
const (
	// ConversationLayoutSlugDir stores per-project transcripts under a single
	// subdirectory of Dir named by ConversationSlug(projectDir) (Claude Code).
	ConversationLayoutSlugDir = "slug_dir"
	// ConversationLayoutJSONLCWD stores JSONL transcripts beneath Dir whose
	// header JSON object records payload.cwd (or cwd) matching the project path
	// (Codex).
	ConversationLayoutJSONLCWD = "jsonl_cwd"
)

// ConversationMirror describes how an agent stores per-project conversation
// files under the user's home directory (decision 0067). Dir must be within
// the agent's StateDirs so carried transcripts persist across stops.
type ConversationMirror struct {
	Dir        string `json:"dir"`
	Layout     string `json:"layout"`
	FileSuffix string `json:"file_suffix,omitempty"`
}

// SettingsMirror names non-secret user configuration files and folders under
// the laptop's home directory that are copied into a sandbox and refreshed on
// each start (decision 0061).
type SettingsMirror struct {
	Files []string `json:"files,omitempty"`
	Dirs  []string `json:"dirs,omitempty"`
}

// GB is a gigabyte as agents' docs give memory: 10^9 bytes, a little less
// than a GiB. A machine of "4 GB" has 3.7 GiB.
const GB = 1_000_000_000

// Inline is an agent's switch to its inline mode: arguments, environment
// variables, or both.
type Inline struct {
	Args []string          `json:"args,omitempty"`
	Env  map[string]string `json:"env,omitempty"`
}

// Has is true when the agent has an inline mode.
func (i Inline) Has() bool { return len(i.Args) > 0 || len(i.Env) > 0 }

// Support is how much the project promises for an agent.
type Support string

// The support levels, from most to least.
const (
	// FirstClass agents are tested end to end on every release, report their
	// status through hooks, resume after a reboot, and can be installed with
	// agents install.
	FirstClass Support = "first-class"
	// Supported agents are in the table and tested when the test host has
	// them; their status comes from screen rules.
	Supported Support = "supported"
	// BestEffort agents are in the table, and contributors keep them working.
	BestEffort Support = "best-effort"
)

func builtinTable() []Agent {
	return slices.Concat(supportedAgents, bestEffortAgents, []Agent{shellAgent})
}

// LoadTable returns a defensive copy of the built-in agent catalogue with
// pinned releases attached from embedded releases.toml. The catalogue is
// decoded lazily once on first use.
func LoadTable() ([]Agent, error) {
	table, err := loadTableCached()
	if err != nil {
		return nil, err
	}
	return cloneAgents(table), nil
}

// All returns a read-only copy of the built-in agent table in support-tier
// order (first-class, supported, best-effort, then shell). Embedded release
// data is verified by tests; callers that need explicit load errors can use
// LoadTable.
func All() []Agent {
	table, err := loadTableCached()
	if err != nil {
		return nil
	}
	return cloneAgents(table)
}

// Find returns a copy of the agent with the given kind.
func Find(kind string) (Agent, bool) {
	table, err := loadTableCached()
	if err != nil {
		return Agent{}, false
	}
	for _, a := range table {
		if a.Kind == kind {
			return cloneAgent(a), true
		}
	}
	return Agent{}, false
}

// DefaultShell returns the kind of the built-in shell row in the agent table.
func DefaultShell() string {
	table, err := loadTableCached()
	if err == nil {
		for _, a := range table {
			if a.IsShell {
				return a.Kind
			}
		}
	}
	return shellAgent.Kind
}

func cloneAgents(src []Agent) []Agent {
	out := make([]Agent, len(src))
	for i, a := range src {
		out[i] = cloneAgent(a)
	}
	return out
}

func cloneAgent(a Agent) Agent {
	out := a
	out.Binaries = slices.Clone(a.Binaries)
	out.Launch = slices.Clone(a.Launch)
	out.SessionSelectFlags = slices.Clone(a.SessionSelectFlags)
	out.Resume = slices.Clone(a.Resume)
	out.Fork = slices.Clone(a.Fork)
	out.Continue = slices.Clone(a.Continue)
	out.Hooks = slices.Clone(a.Hooks)
	out.HookRules = cloneHookRules(a.HookRules)
	out.DangerFlags = slices.Clone(a.DangerFlags)
	out.DangerText = slices.Clone(a.DangerText)
	out.Inline = Inline{
		Args: slices.Clone(a.Inline.Args),
		Env:  maps.Clone(a.Inline.Env),
	}
	out.InstallDirs = slices.Clone(a.InstallDirs)
	out.StateDirs = slices.Clone(a.StateDirs)
	out.RefusedPersistPaths = slices.Clone(a.RefusedPersistPaths)
	out.ProjectFiles = slices.Clone(a.ProjectFiles)
	out.Setup = cloneSetup(a.Setup)
	out.Release = cloneRelease(a.Release)
	out.Egress = slices.Clone(a.Egress)
	out.ProxyEnv = maps.Clone(a.ProxyEnv)
	out.SandboxEnv = maps.Clone(a.SandboxEnv)
	out.CAEnv = slices.Clone(a.CAEnv)
	out.Secrets = cloneSecrets(a.Secrets)
	if a.ModelGateway != nil {
		gw := *a.ModelGateway
		out.ModelGateway = &gw
	}
	out.ModelGuard = cloneModelGuard(a.ModelGuard)
	if a.SubscriptionGateway != nil {
		sg := *a.SubscriptionGateway
		sg.Guard = cloneModelGuard(a.SubscriptionGateway.Guard)
		out.SubscriptionGateway = &sg
	}
	if a.SettingsMirror != nil {
		out.SettingsMirror = &SettingsMirror{
			Files: slices.Clone(a.SettingsMirror.Files),
			Dirs:  slices.Clone(a.SettingsMirror.Dirs),
		}
	}
	if a.Conversations != nil {
		cm := *a.Conversations
		out.Conversations = &cm
	}
	return out
}

func cloneSetup(s *Setup) *Setup {
	if s == nil {
		return nil
	}
	out := *s
	out.Paths = slices.Clone(s.Paths)
	out.LoginStatus = slices.Clone(s.LoginStatus)
	out.LoginFiles = slices.Clone(s.LoginFiles)
	out.LoginEnv = slices.Clone(s.LoginEnv)
	if s.TokenLogin != nil {
		tl := *s.TokenLogin
		tl.Command = slices.Clone(s.TokenLogin.Command)
		out.TokenLogin = &tl
	}
	return &out
}

func cloneRelease(r *Release) *Release {
	if r == nil {
		return nil
	}
	out := *r
	out.Platforms = maps.Clone(r.Platforms)
	if r.Tarball != nil {
		tb := *r.Tarball
		out.Tarball = &tb
	}
	return &out
}

func cloneModelGuard(g *ModelGuard) *ModelGuard {
	if g == nil {
		return nil
	}
	out := *g
	out.Hosts = slices.Clone(g.Hosts)
	out.Paths = slices.Clone(g.Paths)
	out.Files = slices.Clone(g.Files)
	out.Tools = slices.Clone(g.Tools)
	out.Search = slices.Clone(g.Search)
	return &out
}

func cloneSecrets(src []SecretBinding) []SecretBinding {
	if len(src) == 0 {
		return nil
	}
	out := make([]SecretBinding, len(src))
	for i, b := range src {
		out[i] = cloneSecretBinding(b)
	}
	return out
}

func cloneSecretBinding(b SecretBinding) SecretBinding {
	out := b
	out.Hosts = slices.Clone(b.Hosts)
	return out
}

// RefusedPersistPaths returns the deduplicated list of relative guest-home
// paths declared by agents as executable hook/config files that must not
// persist across sandbox starts.
func RefusedPersistPaths() []string {
	var out []string
	for _, a := range All() {
		for _, p := range a.RefusedPersistPaths {
			if p != "" && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// IsRefusedPersistPath reports whether clean (a cleaned POSIX relative path
// under the guest home) names an agent hook/config file that must not persist
// across sandbox starts.
func IsRefusedPersistPath(clean string) bool {
	if clean == "" || clean == "." {
		return false
	}
	for _, p := range RefusedPersistPaths() {
		if clean == p {
			return true
		}
	}
	return false
}

// OverlapsRefusedPersistPath reports whether clean equals, lies inside, or is
// an ancestor directory of any agent's refused persistence path.
func OverlapsRefusedPersistPath(clean string) (string, bool) {
	if clean == "" || clean == "." {
		return "", false
	}
	prefix := clean + "/"
	for _, p := range RefusedPersistPaths() {
		if clean == p || strings.HasPrefix(p, prefix) || strings.HasPrefix(clean, p+"/") {
			return p, true
		}
	}
	return "", false
}

// HookEventRule describes how one agent-specific hook event maps to holder
// status and conversation-ID updates.
type HookEventRule struct {
	Event         string   `json:"event"`
	TypeField     string   `json:"type_field,omitempty"`
	TurnDoneTypes []string `json:"turn_done_types,omitempty"`
	PromptTypes   []string `json:"prompt_types,omitempty"`
	NotifyTypes   []string `json:"notify_types,omitempty"`
	IDField       string   `json:"id_field,omitempty"`
	MessageField  string   `json:"message_field,omitempty"`
}

// FindHookRule returns the agent-defined hook rule matching event, preferring
// the row for kind and falling back to any row in the agent table that defines
// that event name (for example when a custom command invokes a known agent's
// hook).
func FindHookRule(kind, event string) (HookEventRule, bool) {
	table, err := loadTableCached()
	if err != nil {
		return HookEventRule{}, false
	}
	if kind != "" {
		for _, a := range table {
			if a.Kind == kind {
				if r, ok := findHookRuleIn(a.HookRules, event); ok {
					return r, true
				}
				break
			}
		}
	}
	for _, a := range table {
		if r, ok := findHookRuleIn(a.HookRules, event); ok {
			return r, true
		}
	}
	return HookEventRule{}, false
}

func findHookRuleIn(rules []HookEventRule, event string) (HookEventRule, bool) {
	for _, r := range rules {
		if r.Event == event {
			return cloneHookRule(r), true
		}
	}
	return HookEventRule{}, false
}

func cloneHookRule(r HookEventRule) HookEventRule {
	return HookEventRule{
		Event:         r.Event,
		TypeField:     r.TypeField,
		TurnDoneTypes: slices.Clone(r.TurnDoneTypes),
		PromptTypes:   slices.Clone(r.PromptTypes),
		NotifyTypes:   slices.Clone(r.NotifyTypes),
		IDField:       r.IDField,
		MessageField:  r.MessageField,
	}
}

func cloneHookRules(src []HookEventRule) []HookEventRule {
	if len(src) == 0 {
		return nil
	}
	out := make([]HookEventRule, len(src))
	for i, r := range src {
		out[i] = cloneHookRule(r)
	}
	return out
}
