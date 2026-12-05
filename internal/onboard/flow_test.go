package onboard

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func ready(kind, title, login string) api.AgentCheck {
	return api.AgentCheck{Kind: kind, Title: title, Installed: true, OnPath: true, Path: "/home/dev/.local/bin/" + kind, Login: login}
}

func kinds(items []Item) []string {
	var out []string
	for _, it := range items {
		out = append(out, it.Agent.Kind)
	}
	return out
}

func TestChecklistOrderAndTicks(t *testing.T) {
	f := NewFlow("box", []api.AgentCheck{ready("codex", "Codex", api.LoginNo), ready("amp", "Amp", api.LoginYes)}, nil)
	got := kinds(f.Items)
	// First-class and supported first, then best effort, each in table order.
	firstBest := slices.IndexFunc(f.Items, Item.BestEffort)
	for i, it := range f.Items {
		if (i >= firstBest) != it.BestEffort() {
			t.Fatalf("best-effort agents are not all at the end: %v", got)
		}
	}
	if got[0] != "claude" || got[1] != "codex" || slices.Contains(got, "shell") {
		t.Fatalf("order = %v", got)
	}
	for _, it := range f.Items {
		if it.Installed() != it.Chosen {
			t.Errorf("%s: installed %v but ticked %v", it.Agent.Kind, it.Installed(), it.Chosen)
		}
	}
	i := slices.Index(got, "codex")
	f.Toggle(i)
	if !f.Items[i].Chosen {
		t.Fatal("an installed agent was unticked")
	}
	if !f.Missing() {
		t.Fatal("Claude Code is missing, but Missing says no")
	}
	if s := f.Items[i].State(); s != "installed, not logged in" {
		t.Fatalf("state = %q", s)
	}
}

func TestChoose(t *testing.T) {
	f := NewFlow("box", nil, nil)
	if err := f.Choose(" codex, shell,none,,claude "); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, a := range f.Chosen() {
		names = append(names, a.Kind)
	}
	if strings.Join(names, ",") != "claude,codex" {
		t.Fatalf("chosen = %v", names)
	}
	err := CheckAgents("claude,nope")
	var ue *client.UserError
	if !errors.As(err, &ue) || !strings.Contains(ue.Msg, `"nope"`) || !strings.Contains(ue.Hint, "agents ls") {
		t.Fatalf("err = %v", err)
	}
	if err := CheckAgents("shell"); err != nil {
		t.Fatalf("shell: %v", err)
	}
}

func TestFlowInstallsThenLogins(t *testing.T) {
	log := &Log{}
	f := NewFlow("box", []api.AgentCheck{ready("claude", "Claude Code", api.LoginYes)}, log)
	if err := f.Choose("codex,opencode"); err != nil {
		t.Fatal(err)
	}
	f.Start()
	a := f.Next()
	if a.Kind != ActInstall || a.Agent.Kind != "codex" || a.N != 1 || a.Of != 2 || a.Args.Name != "install-codex" {
		t.Fatalf("first = %+v", a)
	}
	// Codex installs, but is not logged in.
	f.Done(a, []api.AgentCheck{ready("claude", "Claude Code", api.LoginYes), ready("codex", "Codex", api.LoginNo)}, true)
	b := f.Next()
	if b.Kind != ActInstall || b.Agent.Kind != "opencode" || b.N != 2 {
		t.Fatalf("second = %+v", b)
	}
	// The user leaves opencode's installer running.
	f.Done(b, nil, false)
	if l := f.Line("opencode"); l.Mark != "✕" || !strings.Contains(l.Try, "installer still runs") || !strings.Contains(l.Try, "box/install-opencode") {
		t.Fatalf("opencode line = %+v", l)
	}
	c := f.Next()
	if c.Kind != ActLogin || c.Agent.Kind != "codex" || c.Args.Name != "login-codex" || c.Of != 1 {
		t.Fatalf("login = %+v", c)
	}
	f.Done(c, []api.AgentCheck{ready("codex", "Codex", api.LoginYes)}, true)
	if d := f.Next(); d.Kind != ActDone {
		t.Fatalf("then %+v", d)
	}
	want := []string{"installed Codex on box", "logged in to Codex on box"}
	if got := log.Lines(); !slices.Equal(got, want) {
		t.Fatalf("log = %q, want %q", got, want)
	}
	if got := f.FirstSession(); got != brand.Name+" run --host box claude" {
		t.Fatalf("first session = %q", got)
	}
	var shown []string
	for _, l := range f.Summary() {
		shown = append(shown, l.Title)
	}
	if !slices.Contains(shown, "opencode") || slices.Contains(shown, "Gemini CLI") {
		t.Fatalf("summary covers %v", shown)
	}
}

func TestFlowSkipStopAndNoLogin(t *testing.T) {
	checks := []api.AgentCheck{ready("codex", "Codex", api.LoginNo), ready("claude", "Claude Code", api.LoginNo)}
	f := NewFlow("box", checks, nil)
	a := f.Next()
	if a.Kind != ActLogin || a.Agent.Kind != "claude" || a.Of != 2 {
		t.Fatalf("first = %+v", a)
	}
	f.Skip(a)
	if b := f.Next(); b.Agent.Kind != "codex" {
		t.Fatalf("after a skip: %+v", b)
	}
	f.Stop()
	if c := f.Next(); c.Kind != ActDone {
		t.Fatalf("after a stop: %+v", c)
	}

	g := NewFlow("box", checks, nil)
	g.NoLogin = true
	if a := g.Next(); a.Kind != ActDone {
		t.Fatalf("NoLogin offered %+v", a)
	}
	if got := g.FirstSession(); got != brand.Name+" run --host box claude" {
		t.Fatalf("first session = %q", got)
	}
	if got := NewFlow("box", nil, nil).FirstSession(); got != brand.Name+" new box" {
		t.Fatalf("with no agent: %q", got)
	}
}

func TestInstallAndLoginArgs(t *testing.T) {
	claude, _ := agents.Find("claude")
	a := InstallArgs(claude)
	if a.Name != "install-claude" || a.Cwd != "~" || a.Setup != api.SetupSkip || !slices.Equal(a.Argv, []string{"/bin/sh", "-c", claude.Setup.Install}) {
		t.Fatalf("install args = %+v", a)
	}
	l, ok := LoginArgs(claude)
	if !ok || !slices.Equal(l.Argv, []string{"/bin/sh", "-c", "claude auth login"}) || l.Agent != "" {
		t.Fatalf("login args = %+v", l)
	}
	agy, _ := agents.Find("antigravity")
	if l, _ := LoginArgs(agy); l.Agent != "antigravity" || len(l.Argv) != 0 {
		t.Fatalf("an agent whose first start is its login starts as itself: %+v", l)
	}
	aider, _ := agents.Find("aider")
	if _, ok := LoginArgs(aider); ok {
		t.Fatal("aider has no login command")
	}
	if got := LoginCommand("box", agy); got != brand.Name+" agents login antigravity box" {
		t.Fatalf("login command = %q", got)
	}
	if got := LoginCommand("box", claude); got != brand.Name+" agents login claude box" {
		t.Fatalf("claude login command = %q", got)
	}
	if got := LoginCommand("box", aider); got != "" {
		t.Fatalf("aider login command = %q", got)
	}
	if got := InstallCommand("box", "claude"); got != brand.Name+" agents install claude box" {
		t.Fatalf("install command = %q", got)
	}
}

func TestDescribe(t *testing.T) {
	cases := []struct {
		c          api.AgentCheck
		mark, want string
	}{
		{api.AgentCheck{Kind: "gemini", Title: "Gemini CLI"}, "✕", "agents install gemini box"},
		{api.AgentCheck{Kind: "opencode", Title: "opencode", Installed: true, Path: "/home/dev/.opencode/bin/opencode"}, "✕", `export PATH="/home/dev/.opencode/bin:$PATH"`},
		{api.AgentCheck{Kind: "opencode", Title: "opencode", Installed: true, Path: "/home/dev/o'connor/$(id)/opencode"}, "✕", "printf '%s\\n'"},
		{ready("claude", "Claude Code", api.LoginYes), "✓", ""},
		{ready("codex", "Codex", api.LoginNo), "!", "agents login codex box"},
		{ready("antigravity", "Antigravity CLI", api.LoginUnknown), "?", "if it asks you to log in: " + brand.Name + " agents login antigravity box"},
		{ready("aider", "Aider", api.LoginNo), "!", "--secret ANTHROPIC_API_KEY"},
	}
	for _, tc := range cases {
		l := Describe("box", tc.c)
		if l.Mark != tc.mark || !strings.Contains(l.Try, tc.want) || l.Short == "" {
			t.Errorf("%s: %+v, want mark %s and a try with %q", tc.c.Kind, l, tc.mark, tc.want)
		}
	}
}

func TestIsWalledFloor(t *testing.T) {
	for _, tc := range []struct {
		floor string
		want  bool
	}{
		{"", false},
		{"none", false},
		{" NONE ", false},
		{"process", true},
		{"gvisor", true},
		{"microvm", true},
		{" GVisor ", true},
		{"bogus", false},
	} {
		if got := IsWalledFloor(tc.floor); got != tc.want {
			t.Errorf("IsWalledFloor(%q) = %v, want %v", tc.floor, got, tc.want)
		}
	}
}

func TestHostAgentsWalledAndUnwalled(t *testing.T) {
	claude, _ := agents.Find("claude")
	codex, _ := agents.Find("codex")
	gemini, _ := agents.Find("gemini")

	var wantPinned int
	for _, a := range agents.All() {
		if a.Release != nil {
			if _, ok := a.Release.AssetFor("linux", "amd64"); ok {
				wantPinned++
			}
		}
	}

	// Walled floors report every pinned release from releases.toml as ready,
	// cached or fetched on first use, with zero agents install Try hints.
	for _, floor := range []string{api.LevelProcess, api.LevelGVisor, api.LevelMicroVM} {
		rep := HostAgents("hb", floor, "amd64", []api.AgentCheck{
			{Kind: "claude", Title: "Claude Code", Installed: false, PinnedVersion: claude.Release.Version, PinnedCached: true},
			{Kind: "codex", Title: "Codex", Installed: false, PinnedVersion: codex.Release.Version + "\x1b[2J", PinnedCached: false},
			{Kind: "gemini", Title: "Gemini CLI", Installed: false, PinnedVersion: gemini.Release.Version, PinnedCached: true},
		})
		if !rep.Walled || rep.Floor != floor {
			t.Fatalf("%s: report = Walled:%v Floor:%q", floor, rep.Walled, rep.Floor)
		}
		if len(rep.Lines) != wantPinned {
			t.Fatalf("%s: got %d pinned lines, want %d: %+v", floor, len(rep.Lines), wantPinned, rep.Lines)
		}
		byKind := map[string]Line{}
		for _, l := range rep.Lines {
			byKind[l.Kind] = l
			if l.Mark != "✓" || l.Try != "" {
				t.Errorf("%s/%s: unexpected line %+v (want ✓ and empty Try)", floor, l.Kind, l)
			}
			if strings.ContainsAny(l.State, "\x1b\x07") {
				t.Errorf("%s/%s: uncleaned state %q", floor, l.Kind, l.State)
			}
		}
		if byKind["claude"].State != claude.Release.Version+", cached" {
			t.Errorf("%s claude = %q", floor, byKind["claude"].State)
		}
		if byKind["gemini"].State != gemini.Release.Version+", cached" {
			t.Errorf("%s gemini = %q", floor, byKind["gemini"].State)
		}
		if byKind["opencode"].State == "" || !strings.HasSuffix(byKind["opencode"].State, ", fetched on first use") {
			t.Errorf("%s opencode (older helper fallback) = %q", floor, byKind["opencode"].State)
		}
		if got := rep.FirstSession("hb"); got != brand.Name+" run --host hb claude" {
			t.Errorf("%s FirstSession = %q", floor, got)
		}
		if got := rep.FirstSession("my box"); got != brand.Name+" run --host 'my box' claude" {
			t.Errorf("%s FirstSession quoted = %q", floor, got)
		}
	}

	// Unsupported arch reports no pinned agents for that arch.
	if rep := HostAgents("hb", api.LevelGVisor, "riscv64", nil); !rep.Walled || len(rep.Lines) != 0 {
		t.Errorf("riscv64 pinned report = %+v, want walled with 0 lines", rep)
	}

	// Unwalled floors keep host-install checks and Try hints, and omit
	// best-effort agents that were only cached for walled sessions.
	for _, floor := range []string{"", api.LevelNone} {
		rep := HostAgents("box", floor, "amd64", []api.AgentCheck{
			{Kind: "claude", Title: "Claude Code", Installed: false, PinnedVersion: claude.Release.Version, PinnedCached: false},
			{Kind: "gemini", Title: "Gemini CLI", Installed: false, PinnedVersion: gemini.Release.Version, PinnedCached: true},
		})
		if rep.Walled {
			t.Fatalf("%q: unexpectedly walled", floor)
		}
		if len(rep.Lines) != 1 || rep.Lines[0].Kind != "claude" || rep.Lines[0].Mark != "✕" || !strings.Contains(rep.Lines[0].Try, "agents install claude box") {
			t.Fatalf("%q: lines = %+v", floor, rep.Lines)
		}
	}
}

func TestFlowNextUsesFlowItemAgent(t *testing.T) {
	f := NewFlow("box", nil, nil)
	for i := range f.Items {
		if f.Items[i].Agent.Kind == "codex" {
			f.Items[i].Agent.Setup.Install = "echo local-codex-installer"
			f.Toggle(i)
		}
	}
	a := f.Next()
	if a.Kind != ActInstall || a.Agent.Kind != "codex" {
		t.Fatalf("Next() = %+v, want install codex", a)
	}
	if want := []string{"/bin/sh", "-c", "echo local-codex-installer"}; !slices.Equal(a.Args.Argv, want) {
		t.Fatalf("Args.Argv = %q, want %q", a.Args.Argv, want)
	}
	// The package-wide agent catalogue must remain unmodified.
	codex, ok := agents.Find("codex")
	if !ok || codex.Setup.Install == "echo local-codex-installer" {
		t.Fatalf("global codex.Setup.Install was mutated: %q", codex.Setup.Install)
	}
}
