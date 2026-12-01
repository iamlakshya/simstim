package agents

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Each first-class agent gives the form of its own session IDs, and each
// form in the table is a regular expression. An ID passes only as a whole.
// An agent without a form takes no ID.
func TestValidID(t *testing.T) {
	for _, a := range All() {
		if a.IDPattern == "" {
			if a.Support == FirstClass {
				t.Errorf("%s: a first-class agent needs the form of its session IDs", a.Kind)
			}
			continue
		}
		if _, err := regexp.Compile(a.IDPattern); err != nil {
			t.Errorf("%s: %v", a.Kind, err)
		}
	}
	const uuid4, uuid7 = "3f2b8c1e-9d4a-4e6b-8f7c-1a2b3c4d5e6f", "0199a3f1-7c2e-7d4b-9a5e-3f1c2b4d5e6f"
	for _, c := range []struct {
		kind, id string
		ok       bool
	}{
		// Claude Code's IDs are UUIDs, and Codex makes UUIDv7 IDs.
		{"claude", uuid4, true},
		{"claude", uuid7, true},
		{"codex", uuid7, true},
		{"codex", uuid4, true},
		{"claude", "--dangerously-skip-permissions", false},
		{"claude", "--permission-mode=bypassPermissions", false},
		{"claude", "", false},
		{"claude", strings.ToUpper(uuid4), false},
		{"claude", uuid4 + "\n", false},
		{"claude", uuid4 + " --yolo", false},
		{"claude", "-" + uuid4, false},
		{"claude", uuid4[:35], false},
		{"claude", "my-session", false},
		{"codex", "--yolo", false},
		{"codex", "-p", false},
		{"codex", "session_" + uuid4, false},
		// Without a form, no ID passes.
		{"opencode", uuid4, false},
		{"droid", uuid4, false},
		{"shell", uuid4, false},
		// Kimi Code takes session_<uuidv4> and refuses bare UUIDs and flags.
		{"kimi", "session_" + uuid4, true},
		{"kimi", uuid4, false},
		{"kimi", "session_" + uuid7, false},
		{"kimi", "--yolo", false},
		// Copilot, Kiro, pi and Vibe accept UUIDs and refuse flags.
		{"copilot", uuid4, true},
		{"copilot", "--yolo", false},
		{"kiro", uuid4, true},
		{"kiro", "--trust-all-tools", false},
		{"pi", uuid7, true},
		{"pi", "--continue", false},
		{"vibe", uuid4, true},
		{"vibe", "--yolo", false},
	} {
		a, ok := Find(c.kind)
		if !ok {
			t.Fatalf("no agent %s", c.kind)
		}
		if got := a.ValidID(c.id); got != c.ok {
			t.Errorf("%s: ValidID(%q) = %v, want %v", c.kind, c.id, got, c.ok)
		}
	}
	// A form without anchors still has to match the whole ID.
	if a := (Agent{IDPattern: "[0-9]+"}); a.ValidID("12 --yolo") || !a.ValidID("12") {
		t.Error("a form without anchors matched part of an ID")
	}
	if a := (Agent{IDPattern: "("}); a.ValidID("(") {
		t.Error("a form that does not compile took an ID")
	}
}

// Codex takes its session ID as a positional argument, so its resume
// command ends the options with "--" before it.
func TestCodexResumeEndsTheOptions(t *testing.T) {
	a, _ := Find("codex")
	got := Expand(a.Resume, map[string]string{"agent_session_id": "--yolo"})
	if want := []string{"codex", "--no-daemon", "resume", "--", "--yolo"}; !slices.Equal(got, want) {
		t.Errorf("resume = %q, want %q", got, want)
	}
}

func TestEveryAgentHasASupportLevel(t *testing.T) {
	all := All()
	seen := map[string]bool{}
	for i, a := range all {
		switch a.Support {
		case FirstClass, Supported, BestEffort:
		default:
			t.Errorf("%s: support level %q", a.Kind, a.Support)
		}
		if seen[a.Kind] {
			t.Errorf("%s: twice in the table", a.Kind)
		}
		seen[a.Kind] = true
		if len(a.Launch) == 0 || len(a.Binaries) == 0 {
			t.Errorf("%s: no launch command or binary", a.Kind)
		}
		if i > 0 && rank(a.Support) < rank(all[i-1].Support) && a.Kind != "shell" {
			t.Errorf("%s (%s) comes after %s (%s): list the more supported agents first", a.Kind, a.Support, all[i-1].Kind, all[i-1].Support)
		}
	}
}

func TestFirstClassAgents(t *testing.T) {
	// Claude Code and Codex are first-class from day one: hooks for status,
	// and resume after a reboot.
	for _, k := range []string{"claude", "codex"} {
		a, ok := Find(k)
		if !ok || a.Support != FirstClass {
			t.Fatalf("%s: want first-class, got %+v", k, a.Support)
		}
		if len(a.Hooks) == 0 || len(a.Resume) == 0 || len(a.Continue) == 0 {
			t.Errorf("%s: a first-class agent needs hooks, resume and continue", k)
		}
	}
}

func TestAntigravity(t *testing.T) {
	a, ok := Find("antigravity")
	if !ok || a.Binaries[0] != "agy" {
		t.Fatalf("antigravity: %+v", a)
	}
	got := Expand(a.Resume, map[string]string{"agent_session_id": "c-123"})
	if want := []string{"agy", "--conversation", "c-123"}; len(got) != 3 || got[2] != want[2] {
		t.Errorf("resume = %v, want %v", got, want)
	}
}

// The memory that each agent's own docs ask for, where they name it.
func TestMemory(t *testing.T) {
	want := map[string]int64{"claude": 4 * GB, "codex": 4 * GB}
	for _, a := range All() {
		if a.Memory != want[a.Kind] {
			t.Errorf("%s asks for %d bytes, want %d", a.Kind, a.Memory, want[a.Kind])
		}
	}
}

func rank(s Support) int {
	return map[Support]int{FirstClass: 0, Supported: 1, BestEffort: 2}[s]
}

func TestEveryCheckedAgentCanBeInstalled(t *testing.T) {
	for _, a := range All() {
		if (a.Support == FirstClass || a.Support == Supported) && a.Kind != "shell" {
			if a.Setup == nil || a.Setup.Install == "" || a.Setup.Source == "" || a.Setup.Login == "" {
				t.Errorf("%s: a first-class or supported agent needs an install command, its source and a login", a.Kind)
			}
		}
	}
}

func TestFirstClassEgressHosts(t *testing.T) {
	claude, ok := Find("claude")
	if !ok {
		t.Fatal("claude agent missing")
	}
	wantClaude := []string{"api.anthropic.com", "platform.claude.com", "claude.ai", "claude.com", "sso.claude.com"}
	if !slices.Equal(claude.Egress, wantClaude) {
		t.Errorf("claude.Egress = %q, want %q", claude.Egress, wantClaude)
	}
	for _, forbidden := range []string{"downloads.claude.ai", "mcp-proxy.anthropic.com"} {
		if slices.Contains(claude.Egress, forbidden) {
			t.Errorf("claude.Egress must not include %q", forbidden)
		}
	}

	codex, ok := Find("codex")
	if !ok {
		t.Fatal("codex agent missing")
	}
	wantCodex := []string{"api.openai.com", "chatgpt.com", "auth.openai.com"}
	if !slices.Equal(codex.Egress, wantCodex) {
		t.Errorf("codex.Egress = %q, want %q", codex.Egress, wantCodex)
	}
}

func TestFirstClassModelGatewayAndGuard(t *testing.T) {
	hosts := ModelHosts()
	wantHosts := []string{"api.anthropic.com", "api.openai.com", "chatgpt.com"}
	if !slices.Equal(hosts, wantHosts) {
		t.Fatalf("ModelHosts() = %q, want %q", hosts, wantHosts)
	}

	claude, _ := Find("claude")
	if claude.ModelGateway == nil || claude.ModelGateway.Route != "anthropic" ||
		claude.ModelGateway.BaseURLEnv != "ANTHROPIC_BASE_URL" ||
		claude.ModelGateway.UpstreamHost() != "api.anthropic.com" {
		t.Fatalf("claude.ModelGateway = %+v", claude.ModelGateway)
	}
	if claude.ModelGuard == nil || claude.ModelGuard.Wire != "anthropic-messages" {
		t.Fatalf("claude.ModelGuard = %+v", claude.ModelGuard)
	}
	if slices.Contains(claude.ModelGuard.Paths, "POST /v1/messages/batches") {
		t.Error("claude.ModelGuard.Paths must never include /v1/messages/batches")
	}
	if b, ok := FindSecretBinding(claude, "CLAUDE_CODE_OAUTH_TOKEN"); !ok {
		t.Error("missing CLAUDE_CODE_OAUTH_TOKEN binding")
	} else if h, v := b.FormatHeader("tok"); h != "Authorization" || v != "Bearer tok" {
		t.Errorf("FormatHeader = (%q, %q), want (Authorization, Bearer tok)", h, v)
	}

	codex, _ := Find("codex")
	if codex.ModelGateway == nil || codex.ModelGateway.Route != "openai" ||
		codex.ModelGateway.BaseURLPath != "/v1" ||
		!strings.Contains(codex.ModelGateway.ConfigTmpl, "supports_websockets = false") ||
		!strings.Contains(codex.ModelGateway.ConfigTmpl, `sandbox_mode = "danger-full-access"`) ||
		strings.Contains(codex.ModelGateway.ConfigTmpl, "approval_policy") {
		t.Fatalf("codex.ModelGateway = %+v", codex.ModelGateway)
	}
	if codex.ModelGuard == nil || codex.ModelGuard.Wire != "openai-responses" {
		t.Fatalf("codex.ModelGuard = %+v", codex.ModelGuard)
	}
	if codex.SubscriptionGateway == nil || codex.SubscriptionGateway.Route != "chatgpt" ||
		codex.SubscriptionGateway.UpstreamHost() != "chatgpt.com" ||
		codex.SubscriptionGateway.SecretEnv != "CODEX_AUTH_JSON" ||
		codex.SubscriptionGateway.AccountHeader != "Chatgpt-Account-Id" ||
		!strings.Contains(codex.SubscriptionGateway.ConfigTmpl, `sandbox_mode = "danger-full-access"`) ||
		strings.Contains(codex.SubscriptionGateway.ConfigTmpl, "approval_policy") ||
		codex.SubscriptionGateway.Guard == nil ||
		!slices.Contains(codex.SubscriptionGateway.Guard.Paths, "POST /backend-api/codex/responses") {
		t.Fatalf("codex.SubscriptionGateway = %+v", codex.SubscriptionGateway)
	}
	if route, ok := FindGatewayRouteForHost("chatgpt.com"); !ok || route != "chatgpt" {
		t.Fatalf("FindGatewayRouteForHost(chatgpt.com) = (%q, %v), want (chatgpt, true)", route, ok)
	}
}

func TestAgentsDiskDirsAndSandboxEnv(t *testing.T) {
	claude, ok := Find("claude")
	if !ok {
		t.Fatal("claude agent missing")
	}
	if !slices.Contains(claude.InstallDirs, ".local/share/claude") {
		t.Errorf("claude.InstallDirs = %q, want .local/share/claude", claude.InstallDirs)
	}
	if claude.SandboxEnv["DISABLE_AUTOUPDATER"] != "1" {
		t.Errorf("claude.SandboxEnv = %v, want DISABLE_AUTOUPDATER=1", claude.SandboxEnv)
	}

	codex, ok := Find("codex")
	if !ok {
		t.Fatal("codex agent missing")
	}
	if !slices.Contains(codex.InstallDirs, ".codex/packages") {
		t.Errorf("codex.InstallDirs = %q, want .codex/packages", codex.InstallDirs)
	}
	if codex.SandboxEnv["NO_UPDATE_NOTIFIER"] != "1" {
		t.Errorf("codex.SandboxEnv = %v, want NO_UPDATE_NOTIFIER=1", codex.SandboxEnv)
	}

	opencode, ok := Find("opencode")
	if !ok {
		t.Fatal("opencode agent missing")
	}
	if !slices.Contains(opencode.InstallDirs, ".opencode") {
		t.Errorf("opencode.InstallDirs = %q, want .opencode", opencode.InstallDirs)
	}
}

func TestConversationMirrorAndSlug(t *testing.T) {
	if got, want := ConversationKinds(), []string{"claude", "codex"}; !slices.Equal(got, want) {
		t.Fatalf("ConversationKinds() = %q, want %q", got, want)
	}
	for _, tc := range []struct {
		in, want string
	}{
		{"/Users/me/work/app", "-Users-me-work-app"},
		{"/home/dev/my_project.v2", "-home-dev-my-project-v2"},
		{"/home/dev/with space/app/", "-home-dev-with-space-app"},
		{`C:\Users\me\repo`, "C--Users-me-repo"},
		{"", ""},
		{".", ""},
	} {
		if got := ConversationSlug(tc.in); got != tc.want {
			t.Errorf("ConversationSlug(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	for _, a := range All() {
		if a.Conversations == nil {
			if a.SupportsContinueConversation() {
				t.Errorf("%s: SupportsContinueConversation() = true without Conversations spec", a.Kind)
			}
			continue
		}
		if !a.SupportsContinueConversation() {
			t.Errorf("%s: has Conversations %+v but SupportsContinueConversation() = false", a.Kind, a.Conversations)
		}
		if !slices.Contains(a.StateDirs, a.Conversations.Dir) {
			t.Errorf("%s: Conversations.Dir %q must be listed in StateDirs %q", a.Kind, a.Conversations.Dir, a.StateDirs)
		}
		if len(a.Continue) == 0 {
			t.Errorf("%s: Conversations requires a Continue command", a.Kind)
		}
	}
}

func TestFirstClassLoginFilesAndCodexStateDirs(t *testing.T) {
	claude, ok := Find("claude")
	if !ok {
		t.Fatal("claude agent missing")
	}
	wantClaudeLogin := []string{"~/.claude/.credentials.json", "~/.config/anthropic/"}
	if !slices.Equal(claude.Setup.LoginFiles, wantClaudeLogin) {
		t.Errorf("claude.Setup.LoginFiles = %q, want %q", claude.Setup.LoginFiles, wantClaudeLogin)
	}

	codex, ok := Find("codex")
	if !ok {
		t.Fatal("codex agent missing")
	}
	wantCodexState := []string{".codex/sessions", ".codex/archived_sessions"}
	if !slices.Equal(codex.StateDirs, wantCodexState) {
		t.Errorf("codex.StateDirs = %q, want %q", codex.StateDirs, wantCodexState)
	}
	if slices.Contains(codex.StateDirs, ".codex/state_5.sqlite") {
		t.Error("codex.StateDirs must not include .codex/state_5.sqlite")
	}
}

func TestMoreBestEffortAgentRows(t *testing.T) {
	const uuid4 = "3f2b8c1e-9d4a-4e6b-8f7c-1a2b3c4d5e6f"

	copilot, ok := Find("copilot")
	if !ok || copilot.Support != BestEffort {
		t.Fatalf("copilot = %+v (ok=%v)", copilot, ok)
	}
	if got := Expand(copilot.Resume, map[string]string{"agent_session_id": uuid4}); !slices.Equal(got, []string{"copilot", "--resume=" + uuid4}) {
		t.Errorf("copilot resume = %q", got)
	}
	wantCopilotEgress := []string{
		"github.com/login/", "api.github.com/user", "api.github.com/copilot_internal/",
		"*.githubcopilot.com", "copilot-proxy.githubusercontent.com",
	}
	if !slices.Equal(copilot.Egress, wantCopilotEgress) {
		t.Errorf("copilot.Egress = %q, want %q", copilot.Egress, wantCopilotEgress)
	}
	if len(copilot.Secrets) != 0 {
		t.Errorf("copilot.Secrets = %+v, want empty while header is unverified", copilot.Secrets)
	}

	kiro, ok := Find("kiro")
	if !ok || kiro.Support != BestEffort || !slices.Equal(kiro.Binaries, []string{"kiro-cli"}) {
		t.Fatalf("kiro = %+v (ok=%v)", kiro, ok)
	}
	if !slices.Equal(kiro.Setup.LoginStatus, []string{"kiro-cli", "whoami"}) {
		t.Errorf("kiro.Setup.LoginStatus = %q", kiro.Setup.LoginStatus)
	}
	if len(kiro.Setup.LoginEnv) != 0 {
		t.Errorf("kiro.Setup.LoginEnv = %q, want empty (KIRO_API_KEY is non-TUI only)", kiro.Setup.LoginEnv)
	}
	if len(kiro.Egress) != 11 || !slices.Contains(kiro.Egress, "runtime.eu-central-1.kiro.dev") {
		t.Errorf("kiro.Egress = %q, want 11 regional hosts", kiro.Egress)
	}

	droid, ok := Find("droid")
	if !ok || droid.Support != BestEffort {
		t.Fatalf("droid = %+v (ok=%v)", droid, ok)
	}
	if droid.Setup.Login != "droid" {
		t.Errorf("droid.Setup.Login = %q, want %q", droid.Setup.Login, "droid")
	}
	if droid.IDPattern != "" {
		t.Errorf("droid.IDPattern = %q, want empty while unverified", droid.IDPattern)
	}
	if !slices.Equal(droid.Continue, []string{"droid", "--resume", "--last"}) {
		t.Errorf("droid.Continue = %q", droid.Continue)
	}

	pi, ok := Find("pi")
	if !ok || pi.Support != BestEffort {
		t.Fatalf("pi = %+v (ok=%v)", pi, ok)
	}
	if len(pi.DangerFlags) != 0 || len(pi.Egress) != 0 {
		t.Errorf("pi DangerFlags=%q Egress=%q, want both empty", pi.DangerFlags, pi.Egress)
	}
	if !slices.Contains(pi.Setup.LoginFiles, "~/.pi/agent/auth.json") {
		t.Errorf("pi.Setup.LoginFiles = %q", pi.Setup.LoginFiles)
	}

	kimi, ok := Find("kimi")
	if !ok || kimi.Support != BestEffort {
		t.Fatalf("kimi = %+v (ok=%v)", kimi, ok)
	}
	if b, ok := FindSecretBinding(kimi, "KIMI_API_KEY"); !ok {
		t.Fatal("kimi missing KIMI_API_KEY secret binding")
	} else if h, v := b.FormatHeader("k"); h != "Authorization" || v != "Bearer k" || !slices.Equal(b.Hosts, []string{"api.kimi.com", "api.moonshot.ai"}) {
		t.Errorf("kimi secret binding = %+v", b)
	}

	vibe, ok := Find("vibe")
	if !ok || vibe.Support != BestEffort {
		t.Fatalf("vibe = %+v (ok=%v)", vibe, ok)
	}
	if vibe.Setup.Login != "vibe --setup" || !slices.Contains(vibe.Setup.LoginFiles, "~/.vibe/.env") {
		t.Errorf("vibe.Setup = %+v", vibe.Setup)
	}
	if !slices.Equal(vibe.CAEnv, []string{"SSL_CERT_FILE", "SSL_CERT_DIR"}) {
		t.Errorf("vibe.CAEnv = %q", vibe.CAEnv)
	}
	if b, ok := FindSecretBinding(vibe, "MISTRAL_API_KEY"); !ok {
		t.Fatal("vibe missing MISTRAL_API_KEY secret binding")
	} else if h, v := b.FormatHeader("m"); h != "Authorization" || v != "Bearer m" {
		t.Errorf("vibe secret binding = %+v", b)
	}

	for _, kind := range []string{"copilot", "kiro", "droid", "pi", "kimi", "vibe"} {
		a, _ := Find(kind)
		if a.Setup == nil || a.Setup.Install == "" || a.Setup.Source == "" || a.Setup.Login == "" {
			t.Errorf("%s: Setup must declare Install, Source and Login", kind)
		}
		if len(a.Resume) == 0 || len(a.Continue) == 0 {
			t.Errorf("%s: must declare Resume and Continue", kind)
		}
	}
}
