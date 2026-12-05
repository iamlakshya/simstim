package agents

import (
	"slices"
	"testing"
	"testing/fstest"
)

func TestRulesLoad(t *testing.T) {
	all, err := LoadRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"claude", "codex", "opencode", "gemini", "amp"} {
		if len(all[kind]) == 0 {
			t.Errorf("no rules for %s", kind)
		}
	}
}

func TestLoadRulesReturnsDefensiveCopy(t *testing.T) {
	first, err := LoadRules()
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	origCount := len(first["claude"])
	if origCount == 0 {
		t.Fatal("expected claude rules")
	}
	origState := first["claude"][0].State

	// Mutate the returned map, slice and nested Condition slices.
	first["claude"][0].State = "corrupted"
	if len(first["claude"][0].Any) > 0 && len(first["claude"][0].Any[0].Contains) > 0 {
		first["claude"][0].Any[0].Contains[0] = "mutated"
	}
	delete(first, "claude")
	first["bogus"] = []Rule{{ID: "bad", State: "working"}}

	second, err := LoadRules()
	if err != nil {
		t.Fatalf("second LoadRules: %v", err)
	}
	if _, ok := second["bogus"]; ok {
		t.Fatal("mutation leaked bogus agent into cached rules")
	}
	if len(second["claude"]) != origCount || second["claude"][0].State != origState {
		t.Fatalf("claude rules mutated through LoadRules(): len=%d state=%q, want len=%d state=%q",
			len(second["claude"]), second["claude"][0].State, origCount, origState)
	}
	state, _, ok := Detect("claude", Screen{Lines: []string{"Do you want to proceed?"}})
	if !ok || state != "needs_input" {
		t.Fatalf("Detect after mutating LoadRules() = (%q, %v), want (needs_input, true)", state, ok)
	}
}

func TestLoadRulesFromFSErrors(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"invalid_toml", `agent = [broken`},
		{"unknown_field", "agent = \"x\"\nextra_key = 1\n"},
		{"bad_regex", "agent = \"x\"\n[[rules]]\nid = \"r\"\nstate = \"working\"\nregex = [\"(\"]\n"},
		{"bad_line_regex", "agent = \"x\"\n[[rules]]\nid = \"r\"\nstate = \"working\"\nline_regex = [\"[\"]\n"},
		{"bad_state", "agent = \"x\"\n[[rules]]\nid = \"r\"\nstate = \"paused\"\nregion = \"screen\"\n"},
		{"empty_state", "agent = \"x\"\n[[rules]]\nid = \"r\"\nregion = \"screen\"\n"},
		{"bad_region_name", "agent = \"x\"\n[[rules]]\nid = \"r\"\nstate = \"working\"\nregion = \"middle:2\"\n"},
		{"bad_region_alpha", "agent = \"x\"\n[[rules]]\nid = \"r\"\nstate = \"working\"\nregion = \"bottom:abc\"\n"},
		{"bad_region_negative", "agent = \"x\"\n[[rules]]\nid = \"r\"\nstate = \"working\"\nregion = \"top:-1\"\n"},
		{"bad_region_empty_count", "agent = \"x\"\n[[rules]]\nid = \"r\"\nstate = \"working\"\nregion = \"top:\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsys := fstest.MapFS{
				"rules/bad.toml": &fstest.MapFile{Data: []byte(tc.content)},
			}
			if _, err := loadRulesFromFS(fsys); err == nil {
				t.Fatalf("loadRulesFromFS(%s) = nil, want error", tc.name)
			}
		})
	}

	// Valid states (including idle) and top:0 / bottom:0 must still load cleanly.
	validFS := fstest.MapFS{
		"rules/ok.toml": &fstest.MapFile{Data: []byte("agent = \"x\"\n[[rules]]\nid = \"r\"\nstate = \"idle\"\nregion = \"top:0\"\ncontains = [\"Ready\"]\n")},
	}
	if _, err := loadRulesFromFS(validFS); err != nil {
		t.Fatalf("loadRulesFromFS(valid idle/top:0) = %v, want nil", err)
	}
}

func TestScreenRegionsLazyNonEmpty(t *testing.T) {
	s := Screen{
		Title: "working title",
		Lines: []string{"", "first", "  ", "second", "", "third", ""},
	}
	sr := screenRegions{s: s}

	if got := sr.lines("screen"); !slices.Equal(got, s.Lines) {
		t.Fatalf("lines(screen) = %q, want %q", got, s.Lines)
	}
	if got := sr.lines(""); !slices.Equal(got, s.Lines) {
		t.Fatalf("lines('') = %q, want %q", got, s.Lines)
	}
	if got := sr.lines("title"); !slices.Equal(got, []string{"working title"}) {
		t.Fatalf("lines(title) = %q, want [working title]", got)
	}
	if sr.nonEmptyBuilt {
		t.Fatal("nonEmpty was allocated for screen/empty/title regions")
	}

	bottom := sr.lines("bottom:2")
	if !slices.Equal(bottom, []string{"second", "third"}) {
		t.Fatalf("lines(bottom:2) = %q, want [second third]", bottom)
	}
	if !sr.nonEmptyBuilt {
		t.Fatal("expected nonEmptyBuilt after bottom:2")
	}
	top := sr.lines("top:2")
	if !slices.Equal(top, []string{"first", "second"}) {
		t.Fatalf("lines(top:2) = %q, want [first second]", top)
	}
	if &bottom[0] != &top[1] {
		t.Fatal("subsequent bottom/top calls rebuilt nonEmpty instead of reusing cached slice")
	}
	if got := sr.lines("bottom:10"); !slices.Equal(got, []string{"first", "second", "third"}) {
		t.Fatalf("lines(bottom:10) = %q", got)
	}
	if got := sr.lines("top:0"); !slices.Equal(got, []string{"first", "second", "third"}) {
		t.Fatalf("lines(top:0) = %q", got)
	}
	for _, bad := range []string{"bottom:abc", "top:-1", "middle:2", "unknown"} {
		if got := sr.lines(bad); got != nil {
			t.Fatalf("lines(%q) = %q, want nil", bad, got)
		}
	}

	// Screen region lookups must allocate zero times.
	allocs := testing.AllocsPerRun(50, func() {
		r := screenRegions{s: s}
		_ = r.lines("screen")
		_ = r.lines("title")
	})
	if allocs != 0 {
		t.Fatalf("screen/title region lookup allocated %.1f times, want 0", allocs)
	}
}

func TestDetect(t *testing.T) {
	cases := []struct {
		kind  string
		s     Screen
		state string
	}{
		{"claude", Screen{Lines: []string{"", "Bash command", " rm -rf build", "Do you want to proceed?", "❯ 1. Yes", "  2. No"}}, "needs_input"},
		{"claude", Screen{Lines: []string{"> fix the tests", "", "✻ Thinking… (12s · esc to interrupt)"}}, "working"},
		{"claude", Screen{Title: "⠂ Claude Code", Lines: []string{"> hi"}}, "working"},
		{"claude", Screen{Lines: []string{"> ", "? for shortcuts"}}, ""},
		{"codex", Screen{Title: "Action Required", Lines: nil}, "needs_input"},
		{"codex", Screen{Lines: []string{"Would you like to run the following command?", "$ make test"}}, "needs_input"},
		{"opencode", Screen{Lines: []string{"△ Permission required", "bash: ls"}}, "needs_input"},
		{"opencode", Screen{Lines: []string{"■■■■⬝⬝⬝⬝ working"}}, "working"},
		{"shell", Screen{Lines: []string{"$ ls"}}, ""},
	}
	for _, c := range cases {
		state, rule, ok := Detect(c.kind, c.s)
		if (c.state == "" && ok) || (c.state != "" && state != c.state) {
			t.Errorf("%s %v: got %q (rule %q, ok %v), want %q", c.kind, c.s.Lines, state, rule, ok, c.state)
		}
	}
}
