package keymap

import (
	"slices"
	"testing"
)

func TestResolveAndAliases(t *testing.T) {
	km := map[string]any{
		"session: delete":  "X",
		"session: rename":  []any{"r", "F3"},
		"host: details":    "",
		"session: preview": "p",
		"session: new":     true,
		"session: attach":  false,
	}
	entries := Resolve(km)
	byCmd := map[string][]string{}
	for _, e := range entries {
		byCmd[e.Command] = e.Keys
	}
	if !slices.Equal(byCmd["session: delete"], []string{"x"}) {
		t.Errorf("session: delete = %v, want [x]", byCmd["session: delete"])
	}
	if !slices.Equal(byCmd["session: rename"], []string{"r", "f3"}) {
		t.Errorf("session: rename = %v, want [r f3]", byCmd["session: rename"])
	}
	if len(byCmd["host: details"]) != 0 {
		t.Errorf("host: details = %v, want empty", byCmd["host: details"])
	}
	if !slices.Equal(byCmd["session: peek"], []string{"p"}) {
		t.Errorf("session: peek (via alias) = %v, want [p]", byCmd["session: peek"])
	}
	if !slices.Equal(byCmd["session: new"], []string{"n"}) {
		t.Errorf("session: new (bool true) = %v, want [n]", byCmd["session: new"])
	}
	if len(byCmd["session: attach"]) != 0 {
		t.Errorf("session: attach (bool false) = %v, want empty", byCmd["session: attach"])
	}
	if used := UsedOldNames(km); !slices.Equal(used, []string{"session: preview"}) {
		t.Errorf("UsedOldNames = %v, want [session: preview]", used)
	}
}

func TestCheckKey(t *testing.T) {
	for _, good := range []string{"", "a", "A", "+", "ctrl++", "ctrl+o", "alt+e", "ctrl+alt+f2", "enter", "space", "pgdown", "?"} {
		if err := CheckKey(good); err != nil {
			t.Errorf("CheckKey(%q) = %v, want nil", good, err)
		}
	}
	for _, bad := range []string{" a", "ctrl+", "alt+ctrl+e", "ctrl+ctrl+e", "foo+a", "shift+a", " ", "unknownkey"} {
		if err := CheckKey(bad); err == nil {
			t.Errorf("CheckKey(%q) = nil, want error", bad)
		}
	}
}

func TestCommandsSortedAndComplete(t *testing.T) {
	cmds := Commands()
	if !slices.IsSorted(cmds) {
		t.Fatalf("Commands() not sorted: %v", cmds)
	}
	if !slices.Contains(cmds, "session: peek") || slices.Contains(cmds, "session: preview") {
		t.Fatalf("Commands() unexpected peek/preview entries: %v", cmds)
	}
}

func TestOldNamesReturnsImmutableCopy(t *testing.T) {
	cp := OldNames()
	cp["session: preview"] = "tampered"
	cp["session: bogus"] = "session: delete"

	cur, ok := OldName("session: preview")
	if !ok || cur != "session: peek" {
		t.Fatalf("OldName(session: preview) = %q, %v, want session: peek, true", cur, ok)
	}
	if _, ok := OldName("session: bogus"); ok {
		t.Fatal("mutating OldNames() copy affected package table")
	}
	if fresh := OldNames(); fresh["session: preview"] != "session: peek" || len(fresh) != 1 {
		t.Fatalf("fresh OldNames() = %v", fresh)
	}
}
