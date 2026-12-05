package agents

// kimiSessionIDPattern matches Kimi Code's session IDs ("session_<uuidv4>").
// Source: https://github.com/MoonshotAI/kimi-code (spec 17.9).
const kimiSessionIDPattern = `^session_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`

// bestEffortAgents holds every best-effort agent row in table order.
var bestEffortAgents = []Agent{
	{
		Kind: "gemini", Title: "Gemini CLI", Binaries: []string{"gemini"},
		Launch:             []string{"gemini", "--session-id", "{session_uuid}"},
		SessionIDFlag:      "--session-id",
		SessionSelectFlags: []string{"--resume", "-r", "--session-id"},
		Resume:             []string{"gemini", "--resume", "{agent_session_id}"},
		Continue:           []string{"gemini", "--resume"},
		IDCapture:          "choose",
		Support:            BestEffort, // consumer plans moved to Antigravity CLI
		ProjectFiles:       []string{".gemini/**", "GEMINI.md"},
		CAEnv:              []string{"NODE_EXTRA_CA_CERTS"},
		Setup: &Setup{
			Install: "npm install -g @google/gemini-cli",
			Source:  "https://github.com/google-gemini/gemini-cli#readme",
			// The first start offers "Sign in with Google", kept in
			// ~/.gemini/oauth_creds.json (packages/core/src/config/storage.ts);
			// the variables: https://www.geminicli.com/docs/get-started/authentication.
			Login:      "gemini",
			LoginFiles: []string{"~/.gemini/oauth_creds.json"},
			LoginEnv:   []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"},
		},
	},
	{
		Kind: "amp", Title: "Amp", Binaries: []string{"amp"},
		Launch:    []string{"amp"},
		Resume:    []string{"amp", "threads", "continue", "{agent_session_id}"},
		Continue:  []string{"amp", "threads", "continue", "--last"},
		IDCapture: "scan",
		Support:   BestEffort,
		Setup: &Setup{
			// `amp login` and AMP_API_KEY: https://ampcode.com/docs/cli.
			Install:  "curl -fsSL https://ampcode.com/install.sh | bash",
			Source:   "https://ampcode.com/docs/cli",
			Paths:    []string{"~/.local/bin/amp", "~/.amp/bin/amp"},
			Login:    "amp login",
			LoginEnv: []string{"AMP_API_KEY"},
		},
	},
	{
		Kind: "cursor", Title: "Cursor CLI", Binaries: []string{"agent", "cursor-agent"},
		Launch:       []string{"agent"},
		Resume:       []string{"agent", "--resume", "{agent_session_id}"},
		Continue:     []string{"agent", "--continue"},
		IDCapture:    "scan",
		Support:      BestEffort,
		ProjectFiles: []string{".cursor/**", ".cursorrules"},
		Setup: &Setup{
			// `agent login` and CURSOR_API_KEY:
			// https://cursor.com/docs/cli/reference/authentication.
			Install:  "curl https://cursor.com/install -fsS | bash",
			Source:   "https://cursor.com/docs/cli/installation",
			Paths:    []string{"~/.local/bin/agent", "~/.local/bin/cursor-agent"},
			Login:    "agent login",
			LoginEnv: []string{"CURSOR_API_KEY"},
		},
	},
	{
		Kind: "aider", Title: "Aider", Binaries: []string{"aider"},
		Launch:       []string{"aider"},
		Continue:     []string{"aider", "--restore-chat-history"},
		IDCapture:    "none",
		Support:      BestEffort,
		ProjectFiles: []string{".aider.conf.yml", ".aiderignore"},
		CAEnv:        []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"},
		Setup: &Setup{
			// Aider has no login of its own: it uses the model provider's API key.
			Install:  "curl -LsSf https://aider.chat/install.sh | sh",
			Source:   "https://aider.chat/docs/install.html",
			Paths:    []string{"~/.local/bin/aider"},
			LoginEnv: []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY"},
		},
	},
	{
		Kind: "goose", Title: "Goose", Binaries: []string{"goose"},
		Launch:       []string{"goose", "session"},
		Continue:     []string{"goose", "session", "-r"},
		IDCapture:    "none",
		Support:      BestEffort,
		ProjectFiles: []string{".goosehints"},
		Setup: &Setup{
			// `goose configure` sets up a provider and its key.
			Install: "curl -fsSL https://github.com/aaif-goose/goose/releases/download/stable/download_cli.sh | bash",
			Source:  "https://goose-docs.ai/docs/getting-started/installation",
			Paths:   []string{"~/.local/bin/goose"},
			Login:   "goose configure",
		},
	},
	{
		Kind: "copilot", Title: "GitHub Copilot CLI", Binaries: []string{"copilot"},
		// https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference:
		// --resume takes an optional value, so "=" binds {agent_session_id}.
		Launch:    []string{"copilot"},
		Resume:    []string{"copilot", "--resume={agent_session_id}"},
		Continue:  []string{"copilot", "--continue"},
		IDCapture: "none",
		// --session-id takes a valid UUID (verified in copilot 1.0.117 --help).
		IDPattern: uuidPattern,
		// https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference
		// and `copilot --help` (1.0.117): flags that bypass tool, path or URL
		// prompts or grant extra directories. COPILOT_ALLOW_ALL is an env var
		// so guest init only passes it when sandbox.env names it.
		DangerFlags: []string{
			"--allow-all", "--yolo", "--allow-all-tools", "--allow-all-paths", "--allow-all-urls",
			"--autopilot", "--allow-tool=...", "--allow-url=...", "--add-dir=*",
		},
		Support: BestEffort,
		Setup: &Setup{
			// https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/install-copilot-cli
			// Default non-root PREFIX in gh.io/copilot-install is $HOME/.local.
			Install: "curl -fsSL https://gh.io/copilot-install | bash",
			Source:  "https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/install-copilot-cli",
			Paths:   []string{"~/.local/bin/copilot"},
			// `copilot login` (defaults to --device-code over SSH / headless Linux)
			// stores tokens in the system store else ~/.copilot/config.json; no
			// status command. Precedence: COPILOT_GITHUB_TOKEN, GH_TOKEN, GITHUB_TOKEN
			// (verified in `copilot login --help`, 1.0.117).
			Login:      "copilot login",
			LoginFiles: []string{"~/.copilot/config.json"},
			LoginEnv:   []string{"COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"},
		},
		// https://docs.github.com/en/copilot/reference/copilot-allowlist-reference
		// Path-qualified entries make github.com and api.github.com intercepted
		// and allow only those paths under locked preset (spec 8.6, 17.9).
		Egress: []string{
			"github.com/login/",
			"api.github.com/user",
			"api.github.com/copilot_internal/",
			"*.githubcopilot.com",
			"copilot-proxy.githubusercontent.com",
		},
		// https://docs.github.com/en/copilot/concepts/network-settings
		CAEnv: []string{"NODE_EXTRA_CA_CERTS"},
	},
	{
		Kind: "kiro", Title: "Kiro CLI", Binaries: []string{"kiro-cli"},
		// https://kiro.dev/docs/reference/cli-commands/ and
		// https://kiro.dev/docs/cli/chat/session-management/ (verified in
		// `kiro-cli chat --help`, 3.7.1).
		Launch:    []string{"kiro-cli", "chat"},
		Resume:    []string{"kiro-cli", "chat", "--resume-id", "{agent_session_id}"},
		Continue:  []string{"kiro-cli", "chat", "--resume"},
		IDCapture: "none",
		// https://kiro.dev/docs/cli/chat/session-management/: session IDs are UUIDs.
		IDPattern: uuidPattern,
		// https://kiro.dev/docs/reference/cli-commands/ and `kiro-cli chat --help`
		// (3.7.1): -a/--trust-all-tools, --trust-tools and --trust-workspace
		// skip tool or workspace confirmation prompts.
		DangerFlags: []string{"--trust-all-tools", "-a", "--trust-tools=*", "--trust-workspace"},
		Support:     BestEffort,
		Setup: &Setup{
			// https://kiro.dev/docs/cli/ (USER_INSTALL_DIR=$HOME/.local/bin in
			// cli.kiro.dev/install).
			Install: "curl -fsSL https://cli.kiro.dev/install | bash",
			Source:  "https://kiro.dev/docs/cli/",
			Paths:   []string{"~/.local/bin/kiro-cli"},
			// https://kiro.dev/docs/getting-started/authentication/ and
			// https://kiro.dev/docs/reference/cli-commands/#kiro-cli-whoami:
			// `kiro-cli whoami` verified to exit 1 ("Not logged in") when logged
			// out on 3.7.1. KIRO_API_KEY works only without the TUI (spec 17.9).
			Login:       "kiro-cli login --use-device-flow",
			LoginStatus: []string{"kiro-cli", "whoami"},
		},
		// https://kiro.dev/docs/privacy-and-security/firewalls/
		Egress: []string{
			"runtime.us-east-1.kiro.dev",
			"management.us-east-1.kiro.dev",
			"q.us-east-1.amazonaws.com",
			"prod.us-east-1.auth.desktop.kiro.dev",
			"runtime.eu-central-1.kiro.dev",
			"management.eu-central-1.kiro.dev",
			"q.eu-central-1.amazonaws.com",
			"prod.eu-central-1.auth.desktop.kiro.dev",
			"app.kiro.dev",
			"cognito-identity.us-east-1.amazonaws.com",
			"cognito-identity.eu-central-1.amazonaws.com",
		},
	},
	{
		Kind: "droid", Title: "Factory Droid", Binaries: []string{"droid"},
		// https://docs.factory.com/droid-cli/cli-reference and `droid --help`
		// (1.23.0): --resume <id>, --resume --last, and --fork <id>.
		Launch:    []string{"droid"},
		Resume:    []string{"droid", "--resume", "{agent_session_id}"},
		Fork:      []string{"droid", "--fork", "{agent_session_id}"},
		Continue:  []string{"droid", "--resume", "--last"},
		IDCapture: "none",
		// Session ID format is unverified (spec 17.9), so IDPattern stays empty
		// and resumes fall back to Continue.
		// https://docs.factory.com/droid-exec/overview,
		// https://docs.factory.com/droid-cli/settings and `droid --help` (1.23.0):
		// --skip-permissions-unsafe (exec), --auto low|medium|high, and
		// --settings <path> (which can set sessionDefaultSettings.autonomyLevel).
		DangerFlags: []string{"--skip-permissions-unsafe", "--auto=*", "--settings=*"},
		DangerText:  []string{"autonomyLevel"},
		Support:     BestEffort,
		Setup: &Setup{
			// https://docs.factory.com/droid-cli/quickstart (app.factory.ai/cli
			// installs to $HOME/.local/bin/droid).
			Install: "curl -fsSL https://app.factory.ai/cli | sh",
			Source:  "https://docs.factory.com/droid-cli/quickstart",
			Paths:   []string{"~/.local/bin/droid"},
			// Droid documents no login command outside its REPL (/login), so
			// Setup.Login starts `droid` directly (spec 17.9,
			// https://docs.factory.com/droid-cli/quickstart).
			Login:    "droid",
			LoginEnv: []string{"FACTORY_API_KEY"},
		},
		// https://docs.factory.com/enterprise/network-and-deployment
		Egress: []string{
			"api.factory.ai",
			"app.factory.ai",
			"auth.factory.ai",
			"api.workos.com",
			"auth.workos.com",
		},
		CAEnv: []string{"NODE_EXTRA_CA_CERTS"},
	},
	{
		Kind: "pi", Title: "pi", Binaries: []string{"pi"},
		// https://github.com/earendil-works/pi/blob/v1.5.2/packages/coding-agent/docs/cli.md
		// and `pi --help` (1.7.0).
		Launch:    []string{"pi"},
		Resume:    []string{"pi", "--session", "{agent_session_id}"},
		Fork:      []string{"pi", "--fork", "{agent_session_id}"},
		Continue:  []string{"pi", "--continue"},
		IDCapture: "none",
		// Default session IDs are UUIDv7 (docs/cli.md, spec 17.9).
		IDPattern: uuidPattern,
		// pi runs tools without asking for approval, so DangerFlags stays empty
		// (https://github.com/earendil-works/pi/blob/v1.5.2/packages/coding-agent/docs/security.md).
		Support: BestEffort,
		Setup: &Setup{
			// https://github.com/earendil-works/pi/tree/v1.5.2/packages/coding-agent#readme
			Install: "curl -fsSL https://pi.dev/install.sh | sh",
			Source:  "https://github.com/earendil-works/pi/tree/v1.5.2/packages/coding-agent",
			Paths:   []string{"~/.local/bin/pi"},
			// https://github.com/earendil-works/pi/blob/v1.5.2/packages/coding-agent/docs/providers.md
			// and `pi auth --help` (1.7.0): `pi auth login <provider>` requires a
			// provider argument, so Setup.Login opens `pi` for interactive /login;
			// credentials stay in ~/.pi/agent/auth.json.
			Login:      "pi",
			LoginFiles: []string{"~/.pi/agent/auth.json"},
			LoginEnv:   []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"},
		},
		// Fixed egress stays empty because pi's hosts depend on the chosen provider.
		CAEnv: []string{"NODE_EXTRA_CA_CERTS"},
	},
	{
		Kind: "kimi", Title: "Kimi Code", Binaries: []string{"kimi"},
		// https://www.kimi.com/code/docs/en/kimi-code-cli/reference/kimi-command
		// and `kimi --help` / `kimi fork --help` (2.8.1).
		Launch:    []string{"kimi"},
		Resume:    []string{"kimi", "--session", "{agent_session_id}"},
		Fork:      []string{"kimi", "fork", "{agent_session_id}"},
		Continue:  []string{"kimi", "--continue"},
		IDCapture: "none",
		// Session IDs have the form session_<uuidv4> (spec 17.9,
		// https://github.com/MoonshotAI/kimi-code).
		IDPattern: kimiSessionIDPattern,
		// https://www.kimi.com/code/docs/en/kimi-code-cli/reference/kimi-command
		// and `kimi --help` (2.8.1): --auto, --yolo (-y), hidden aliases --yes
		// and --auto-approve, plus --add-dir for extra workspace directories.
		DangerFlags: []string{"--auto", "--yolo", "-y", "--yes", "--auto-approve", "--add-dir=*"},
		Support:     BestEffort,
		Setup: &Setup{
			// https://www.kimi.com/code/docs/en/kimi-code-cli/guides/getting-started
			// code.kimi.com/kimi-code/install.sh installs under $HOME/.kimi-code/bin/kimi.
			Install: "curl -fsSL https://code.kimi.com/kimi-code/install.sh | bash",
			Source:  "https://www.kimi.com/code/docs/en/kimi-code-cli/guides/getting-started",
			Paths:   []string{"~/.kimi-code/bin/kimi", "~/.local/bin/kimi"},
			// `kimi login` runs the device-code flow and stores credentials in
			// ~/.kimi-code/credentials/kimi-code.json
			// (https://www.kimi.com/code/docs/en/kimi-code-cli/reference/kimi-command).
			Login:      "kimi login",
			LoginFiles: []string{"~/.kimi-code/credentials/kimi-code.json"},
			LoginEnv:   []string{"KIMI_API_KEY"},
		},
		// https://github.com/MoonshotAI/kimi-code (spec 17.9).
		Egress: []string{
			"api.kimi.com",
			"auth.kimi.com",
			"api.moonshot.ai",
		},
		Secrets: []SecretBinding{
			{
				Env:    "KIMI_API_KEY",
				Hosts:  []string{"api.kimi.com", "api.moonshot.ai"},
				Header: "Authorization",
				Format: "Bearer {value}",
				Source: "https://github.com/MoonshotAI/kimi-code",
			},
		},
	},
	{
		Kind: "vibe", Title: "Mistral Vibe", Binaries: []string{"vibe"},
		// https://github.com/mistralai/mistral-vibe/blob/v3.1.5/vibe/cli-rust/src/cli.rs
		Launch:    []string{"vibe"},
		Resume:    []string{"vibe", "--resume", "{agent_session_id}"},
		Continue:  []string{"vibe", "--continue"},
		IDCapture: "none",
		// Session IDs are lowercase UUID-shaped 36-char hex strings:
		// https://github.com/mistralai/mistral-vibe/blob/v3.1.5/harness/runtimes/python/python/mistralai_vibe_local_harness/vibe/_session_id.py.
		IDPattern: uuidPattern,
		// https://github.com/mistralai/mistral-vibe/blob/v3.1.5/vibe/cli-rust/src/cli.rs:
		// --auto-approve (alias --yolo), --trust, --smart-approve,
		// --agent=auto-approve, --approval-policy!=ask, and --add-dir.
		DangerFlags: []string{
			"--auto-approve", "--yolo", "--trust", "--smart-approve",
			"--agent=auto-approve", "--approval-policy!=ask", "--add-dir=*",
		},
		DangerText: []string{"auto-approve"},
		Support:    BestEffort,
		Setup: &Setup{
			// https://github.com/mistralai/mistral-vibe#readme
			Install: "curl -LsSf https://mistral.ai/vibe/install.sh | bash",
			Source:  "https://github.com/mistralai/mistral-vibe",
			Paths:   []string{"~/.local/bin/vibe"},
			// `vibe --setup` saves MISTRAL_API_KEY in ~/.vibe/.env (0600):
			// https://github.com/mistralai/mistral-vibe/blob/v3.1.5/vibe/cli-rust/src/cli.rs.
			Login:      "vibe --setup",
			LoginFiles: []string{"~/.vibe/.env"},
			LoginEnv:   []string{"MISTRAL_API_KEY"},
		},
		// https://github.com/mistralai/mistral-vibe/blob/v3.1.5/docs/proxy-setup.md
		Egress: []string{
			"api.mistral.ai",
			"auth.mistral.ai",
		},
		CAEnv: []string{"SSL_CERT_FILE", "SSL_CERT_DIR"},
		Secrets: []SecretBinding{
			{
				Env:    "MISTRAL_API_KEY",
				Hosts:  []string{"api.mistral.ai"},
				Header: "Authorization",
				Format: "Bearer {value}",
				Source: "https://github.com/mistralai/mistral-vibe/blob/v3.1.5/vibe/core/platform_auth/_api_key.py",
			},
		},
	},
}
