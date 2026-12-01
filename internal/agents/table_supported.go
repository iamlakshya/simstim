package agents

// uuidPattern is the form of a UUID in lower case. It is the IDPattern of
// an agent whose session IDs are UUIDs.
const uuidPattern = `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`

// claudeHooks makes Claude Code report its session ID, prompts, finished turns
// and notifications, through --settings (merged with the user's own settings).
const claudeHooks = `{"hooks":{` +
	`"SessionStart":[{"hooks":[{"type":"command","command":"{hook} session-start","timeout":5}]}],` +
	`"UserPromptSubmit":[{"hooks":[{"type":"command","command":"{hook} prompt","timeout":5}]}],` +
	`"Stop":[{"hooks":[{"type":"command","command":"{hook} stop","timeout":5}]}],` +
	`"Notification":[{"hooks":[{"type":"command","command":"{hook} notification","timeout":5}]}]}}`

// supportedAgents holds the first-class and supported agent rows, listed in
// support-tier order before best-effort agents.
var supportedAgents = []Agent{
	{
		Kind: "claude", Title: "Claude Code", Binaries: []string{"claude"},
		Launch:             []string{"claude", "--session-id", "{session_uuid}"},
		SessionIDFlag:      "--session-id",
		SessionSelectFlags: []string{"--resume", "-r", "--continue", "-c", "--session-id"},
		Resume:             []string{"claude", "--resume", "{agent_session_id}"},
		Fork:               []string{"claude", "--resume", "{agent_session_id}", "--fork-session"},
		Continue:           []string{"claude", "--continue"},
		IDCapture:          "choose",
		Hooks:              []string{"--settings", claudeHooks},
		// --session-id "must be a valid UUID":
		// https://code.claude.com/docs/en/cli-reference.
		IDPattern: uuidPattern,
		// https://code.claude.com/docs/en/permission-modes: every mode but
		// default (alias manual) and plan changes what runs without a
		// prompt. The CLI reference: --allowedTools approves tools in
		// advance, --add-dir "grants file access" (both take a list), a
		// plugin can bring hooks, and --settings takes a path, which no
		// check can read.
		DangerFlags: []string{"--dangerously-skip-permissions", "--allow-dangerously-skip-permissions",
			"--permission-mode!=default|manual|plan", "--allowedTools=...", "--allowed-tools=...", "--add-dir=...",
			"--plugin-dir=*", "--plugin-url=*", "--settings!={}"},
		// In inline JSON (--settings, --agents): the mode, the allow list and
		// the extra folders (settings-reference), and the hooks that can
		// approve a tool call (hooks-guide). A subagent has its own
		// permissionMode (sub-agents). sandbox.autoAllowBashIfSandboxed
		// "Run sandboxed commands without a permission prompt", and is true
		// by default, so sandbox.enabled alone turns it on (settings-reference).
		DangerText: []string{"bypassPermissions", "defaultMode!=default|manual|plan", "permissionMode!=default|manual|plan",
			"permissions.allow", "additionalDirectories", "PermissionRequest", "PreToolUse",
			"autoAllowBashIfSandboxed!=false", "sandbox.enabled!=false"},
		Support: FirstClass,
		// https://code.claude.com/docs/en/fullscreen: forces the classic
		// renderer, which keeps the conversation in the terminal's scrollback.
		Inline: Inline{Env: map[string]string{"CLAUDE_CODE_DISABLE_ALTERNATE_SCREEN": "1"}},
		// "4 GB+ RAM": https://code.claude.com/docs/en/setup#system-requirements.
		Memory:              4 * GB,
		InstallDirs:         []string{".local/share/claude"},
		StateDirs:           []string{".claude/projects"},
		RefusedPersistPaths: []string{".claude/settings.json", ".claude/settings.local.json"},
		ProjectFiles:        []string{".claude/**", "CLAUDE.md", ".mcp.json"},
		Setup: &Setup{
			Install: "curl -fsSL https://claude.ai/install.sh | bash",
			Source:  "https://code.claude.com/docs/en/setup",
			Paths:   []string{"~/.local/bin/claude"},
			// `claude auth login` and `claude auth status` (exit 0 when logged
			// in, 1 when not): https://code.claude.com/docs/en/cli-reference.
			// The credentials file, keyless Console profile folder (~/.config/anthropic/)
			// and the variables: https://code.claude.com/docs/en/authentication.
			Login:       "claude auth login",
			LoginStatus: []string{"claude", "auth", "status"},
			LoginFiles:  []string{"~/.claude/.credentials.json", "~/.config/anthropic/"},
			LoginEnv:    []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"},
			TokenLogin: &TokenLogin{ //nolint:gosec // public token prefix metadata, not a credential
				Command:     []string{"claude", "setup-token"},
				SecretEnv:   "CLAUDE_CODE_OAUTH_TOKEN",
				TokenPrefix: "sk-ant-oat01-",
			},
		},
		// https://code.claude.com/docs/en/network-config: downloads.claude.ai
		// (updater) and mcp-proxy.anthropic.com (connectors) are left out on purpose.
		Egress: []string{
			"api.anthropic.com",
			"platform.claude.com",
			"claude.ai",
			"claude.com",
			"sso.claude.com",
		},
		CAEnv:        []string{"NODE_EXTRA_CA_CERTS"},
		Secrets:      claudeSecrets,
		SandboxEnv:   map[string]string{"DISABLE_AUTOUPDATER": "1"},
		ModelGateway: claudeGateway,
		ModelGuard:   claudeGuard,
		SettingsMirror: &SettingsMirror{
			Files: []string{".claude/settings.json", ".claude/CLAUDE.md"},
			Dirs:  []string{".claude/commands", ".claude/agents"},
		},
		Conversations: &ConversationMirror{
			Dir:    ".claude/projects",
			Layout: ConversationLayoutSlugDir,
		},
	},
	{
		Kind: "codex", Title: "Codex", Binaries: []string{"codex"},
		// --no-daemon keeps Codex's work inside the session's PTY and cgroup.
		Launch: []string{"codex", "--no-daemon"},
		// SESSION_ID is a plain positional argument for clap, so "--" ends
		// the options before it (ResumeCommand in codex-rs/cli/src/main.rs).
		Resume:    []string{"codex", "--no-daemon", "resume", "--", "{agent_session_id}"},
		Fork:      []string{"codex", "--no-daemon", "fork", "--", "{agent_session_id}"},
		Continue:  []string{"codex", "--no-daemon", "resume", "--last"},
		IDCapture: "hook",
		// Codex runs the notify program after each turn, with a JSON argument.
		Hooks: []string{"-c", `notify=["{hook_bin}","hook","codex-notify"]`},
		HookRules: []HookEventRule{{
			Event:         "codex-notify",
			TypeField:     "type",
			TurnDoneTypes: []string{"agent-turn-complete"},
			IDField:       "thread-id",
		}},
		// "Codex-generated thread IDs are UUIDv7"
		// (codex-rs/protocol/src/thread_id.rs, tag rust-v0.167.0).
		IDPattern: uuidPattern,
		// codex-rs/utils/cli/src/shared_options.rs and approval_mode_cli_arg.rs,
		// and --search in tui/src/cli.rs ("no per-call approval"), at
		// rust-v0.167.0. --add-dir makes one more folder writable each time.
		// --enable FEATURE is -c features.FEATURE=true (FeatureToggles in
		// cli/src/main.rs). Of the known features, only web_search and
		// web_search_request give a key that the text rules below refuse.
		// --disable sets false, which they allow.
		DangerFlags: []string{"--dangerously-bypass-approvals-and-sandbox", "--yolo", "--dangerously-bypass-hook-trust",
			"--approve-for-me", "--not-so-yolo", "--profile=*", "-p=*", "-a=never", "--ask-for-approval=never",
			"--add-dir=*", "--search", "--enable=web_search|web_search_request"},
		// The keys of -c (config.schema.json at rust-v0.167.0), and the value
		// of -s danger-full-access. The flags' own -c forms: --search sets
		// web_search="live" (tui/src/startup_orchestration.rs), whose default
		// is "cached", and the legacy features.web_search_request=true means
		// "live" too (the config reference). Hook trust is kept in
		// hooks.state, and --add-dir matches sandbox_workspace_write.
		DangerText: []string{"danger-full-access", "approval_policy", "sandbox_mode", "approvals_reviewer",
			"default_permissions", "permissions=*", "permissions.", "profile=*", "sandbox_workspace_write",
			"web_search!=disabled|cached|false", "web_search_request!=false", "hooks.state"},
		Support: FirstClass,
		// codex-rs/tui/src/cli.rs in openai/codex: "Runs the TUI in inline
		// mode, preserving terminal scrollback history."
		Inline: Inline{Args: []string{"--no-alt-screen"}},
		// "4-GB minimum (8-GB recommended)":
		// https://github.com/openai/codex/blob/main/docs/install.md#system-requirements.
		Memory:      4 * GB,
		InstallDirs: []string{".codex/packages"},
		// Verified against codex 0.172.0: resume by UUID and --last recover
		// history from .codex/sessions alone without .codex/state_5.sqlite.
		StateDirs:    []string{".codex/sessions", ".codex/archived_sessions"},
		ProjectFiles: []string{"AGENTS.md", ".codex/**"},
		Setup: &Setup{
			// The installer puts codex in $CODEX_INSTALL_DIR, by default ~/.local/bin.
			Install: "curl -fsSL https://chatgpt.com/codex/install.sh | sh",
			Source:  "https://github.com/openai/codex#readme",
			Paths:   []string{"~/.local/bin/codex"},
			// Device-code login (beta) for hosts without a browser, and auth.json:
			// https://learn.chatgpt.com/docs/auth. `codex login status`
			// exits 0 when logged in and 1 when not (codex-rs/cli/src/login.rs).
			Login:       "codex login --device-auth",
			LoginStatus: []string{"codex", "login", "status"},
			LoginFiles:  []string{"~/.codex/auth.json"},
		},
		// openai/codex model-provider-info/src/lib.rs and login/src/auth/manager.rs.
		Egress: []string{
			"api.openai.com",
			"chatgpt.com",
			"auth.openai.com",
		},
		CAEnv:               []string{"CODEX_CA_CERTIFICATE", "SSL_CERT_FILE"},
		Secrets:             codexSecrets,
		SandboxEnv:          map[string]string{"NO_UPDATE_NOTIFIER": "1"},
		ModelGateway:        codexGateway,
		ModelGuard:          codexGuard,
		SubscriptionGateway: codexSubscriptionGateway,
		SettingsMirror: &SettingsMirror{
			Files: []string{".codex/config.toml"},
		},
		Conversations: &ConversationMirror{
			Dir:        ".codex/sessions",
			Layout:     ConversationLayoutJSONLCWD,
			FileSuffix: ".jsonl",
		},
	},
	{
		Kind: "opencode", Title: "opencode", Binaries: []string{"opencode"},
		Launch:       []string{"opencode"},
		Resume:       []string{"opencode", "-s", "{agent_session_id}"},
		Fork:         []string{"opencode", "-s", "{agent_session_id}", "--fork"},
		Continue:     []string{"opencode", "-c"},
		IDCapture:    "scan",
		Support:      Supported,
		InstallDirs:  []string{".opencode"},
		StateDirs:    []string{".local/share/opencode"},
		ProjectFiles: []string{".opencode/**", "opencode.json", "AGENTS.md"},
		Setup: &Setup{
			Install: "curl -fsSL https://opencode.ai/install | bash",
			Source:  "https://opencode.ai/docs/",
			Paths:   []string{"~/.opencode/bin/opencode"},
			// `opencode auth login` keeps keys in auth.json: https://opencode.ai/docs/cli/.
			Login:      "opencode auth login",
			LoginFiles: []string{"~/.local/share/opencode/auth.json"},
		},
	},
	{
		// Antigravity CLI replaced Gemini CLI for Google's consumer plans on
		// 18 June 2026 (https://www.antigravity.google/docs/cli/commands/resume).
		Kind: "antigravity", Title: "Antigravity CLI", Binaries: []string{"agy"},
		Launch:    []string{"agy"},
		Resume:    []string{"agy", "--conversation", "{agent_session_id}"},
		Continue:  []string{"agy", "--continue"},
		IDCapture: "none",
		Support:   Supported,
		Setup: &Setup{
			// The first start walks through the sign-in. The docs name no
			// status command or credentials file, so the login is unknown.
			Install: "curl -fsSL https://antigravity.google/cli/install.sh | bash",
			Source:  "https://www.antigravity.google/docs/getting-started?tab=cli",
			Paths:   []string{"~/.local/bin/agy"},
			Login:   "agy",
		},
	},
}

// shellAgent sits at the end of the agent table as the general-purpose shell
// fallback.
var shellAgent = Agent{
	Kind: "shell", Title: "Shell", Binaries: []string{"$SHELL"},
	Launch:      []string{"$SHELL", "-l"},
	Continue:    []string{"$SHELL", "-l"},
	IDCapture:   "none",
	Support:     Supported, // and through it, any program
	IsShell:     true,
	ChildSuffix: "sh",
}
