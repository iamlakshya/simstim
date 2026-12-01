// Package keymap holds the launcher's command-to-key table, key syntax
// validation and retired-name aliases (decision 0066). It stays independent of
// Bubble Tea so config validation, docgen, the CLI and the launcher share one
// source of truth.
package keymap

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/brand"
)

// ResumeKey is the default launcher key that resumes an ended session.
const ResumeKey = "u"

// oldNames maps retired [keymap] command names to their current names during
// the deprecation window (docs/contributing/cli-spec.md 3 and 15.1).
var oldNames = map[string]string{
	"session: preview": "session: peek",
}

// OldNames returns a fresh copy of the retired-to-current [keymap] command
// name table during the deprecation window.
func OldNames() map[string]string {
	return maps.Clone(oldNames)
}

// OldName resolves a retired [keymap] command name to its current name.
func OldName(old string) (string, bool) {
	cur, ok := oldNames[old]
	return cur, ok
}

// Entry is one row of an effective launcher keymap.
type Entry struct {
	Command string   `json:"command"`
	Keys    []string `json:"keys"`
}

// DefaultCommands returns the launcher's command names and default keys in
// palette order. Every command listed here is accepted under [keymap] in
// config.toml.
func DefaultCommands() []Entry {
	return []Entry{
		{Command: "session: new", Keys: []string{"n"}},
		{Command: "session: new with the form"},
		{Command: "session: attach", Keys: []string{"enter"}},
		{Command: "session: shell", Keys: []string{"t"}},
		{Command: "session: open in editor", Keys: []string{"o"}},
		{Command: "session: policy", Keys: []string{"p"}},
		{Command: "session: policy log"},
		{Command: "session: peek", Keys: []string{"space"}},
		{Command: "session: stop"},
		{Command: "session: rename", Keys: []string{"r", "f2"}},
		{Command: "session: delete", Keys: []string{"d"}},
		{Command: "session: resume", Keys: []string{ResumeKey}},
		{Command: "session: copy attach command", Keys: []string{"y"}},
		{Command: "session: next waiting", Keys: []string{"w"}},

		{Command: "host: open", Keys: []string{"enter"}},
		{Command: "host: add", Keys: []string{"a"}},
		{Command: "host: set up", Keys: []string{"s"}},
		{Command: "host: details", Keys: []string{"i"}},
		{Command: "host: test"},
		{Command: "host: reconnect"},
		{Command: "host: remove"},

		{Command: "policy: lockdown"},

		{Command: "view: hosts"},
		{Command: "view: all sessions"},
		{Command: "view: search", Keys: []string{"/"}},
		{Command: "view: toggle ended", Keys: []string{"alt+e"}},
		{Command: "view: shortcuts", Keys: []string{"?"}},
		{Command: "view: commands", Keys: []string{"ctrl+o"}},

		{Command: brand.Name + ": settings"},
		{Command: brand.Name + ": about"},
		{Command: brand.Name + ": quit", Keys: []string{"q"}},

		{Command: "debug: start"},
		{Command: "debug: stop"},
		{Command: "debug: save"},
		{Command: "debug: bundle"},
	}
}

// Commands returns every launcher command name that [keymap] accepts, sorted.
func Commands() []string {
	defs := DefaultCommands()
	out := make([]string, len(defs))
	for i, d := range defs {
		out[i] = d.Command
	}
	sort.Strings(out)
	return out
}

// UsedOldNames returns the sorted retired command names present in km.
func UsedOldNames(km map[string]any) []string {
	var used []string
	for old := range oldNames {
		if _, ok := km[old]; ok {
			used = append(used, old)
		}
	}
	sort.Strings(used)
	return used
}

// Lookup looks up name in km, falling back to any retired alias in oldNames
// when the current name is not set.
func Lookup(km map[string]any, name string) (any, bool) {
	if v, ok := km[name]; ok {
		return v, true
	}
	for old, cur := range oldNames {
		if cur == name {
			if v, ok := km[old]; ok {
				return v, true
			}
		}
	}
	return nil, false
}

// ParseKeys decodes a [keymap] value (string, []any of strings, or bool) into
// lower-cased key strings. keepDefaults is true when v is boolean true.
func ParseKeys(v any) (keys []string, keepDefaults bool) {
	switch x := v.(type) {
	case string:
		if x != "" {
			keys = []string{strings.ToLower(x)}
		}
	case []any:
		for _, k := range x {
			if s, ok := k.(string); ok && s != "" {
				keys = append(keys, strings.ToLower(s))
			}
		}
	case bool:
		if x {
			return nil, true
		}
	}
	return keys, false
}

// Resolve returns the effective launcher keymap after applying [keymap]
// overrides in km to DefaultCommands.
func Resolve(km map[string]any) []Entry {
	defs := DefaultCommands()
	out := make([]Entry, len(defs))
	for i, d := range defs {
		e := Entry{Command: d.Command, Keys: slices.Clone(d.Keys)}
		if v, ok := Lookup(km, d.Command); ok {
			keys, keep := ParseKeys(v)
			if !keep {
				e.Keys = keys
			}
		}
		out[i] = e
	}
	return out
}

// modOrder is the exact order in which ultraviolet / Bubble Tea v2 formats
// modifier prefixes on KeyPressMsg.String().
var modOrder = map[string]int{
	"ctrl":  1,
	"alt":   2,
	"shift": 3,
	"meta":  4,
	"hyper": 5,
	"super": 6,
}

// specialKeys are the non-character key names Bubble Tea v2 emits.
var specialKeys = map[string]bool{
	"enter": true, "tab": true, "backspace": true, "esc": true, "space": true,
	"up": true, "down": true, "left": true, "right": true,
	"home": true, "end": true, "pgup": true, "pgdown": true,
	"insert": true, "delete": true, "begin": true, "find": true, "select": true,
	"f1": true, "f2": true, "f3": true, "f4": true, "f5": true, "f6": true,
	"f7": true, "f8": true, "f9": true, "f10": true, "f11": true, "f12": true,
	"f13": true, "f14": true, "f15": true, "f16": true, "f17": true, "f18": true,
	"f19": true, "f20": true,
}

// CheckKey checks whether raw is a key string that the launcher's keymap can
// parse and match against Bubble Tea v2 key presses (docs/contributing/cli-spec.md 13.2).
func CheckKey(raw string) error {
	if raw == "" {
		return nil // empty string unbinds
	}
	low := strings.ToLower(raw)
	if strings.TrimSpace(low) != low {
		return fmt.Errorf("key %q has leading or trailing spaces", raw)
	}
	mods, base, err := splitKeyMods(raw, low)
	if err != nil {
		return err
	}
	if base == "" {
		return fmt.Errorf("key %q has no base key", raw)
	}
	if specialKeys[base] {
		return nil
	}
	r, size := utf8.DecodeRuneInString(base)
	if size != len(base) || r == utf8.RuneError || !unicode.IsPrint(r) || r == ' ' {
		return fmt.Errorf("unknown key %q", raw)
	}
	// Bubble Tea v2 reports shifted printable characters by their text (e.g. "A"),
	// never as "shift+a", so a shift-only modifier on a printable rune never matches.
	if len(mods) == 1 && mods[0] == "shift" {
		return fmt.Errorf("key %q never matches (shift on a printable key sends its character directly)", raw)
	}
	return nil
}

// splitKeyMods splits a lower-cased key binding like "ctrl+alt+e" or "ctrl++"
// into its modifier prefixes and base key, validating modifier names, duplicates,
// and Bubble Tea v2's canonical modifier order.
func splitKeyMods(raw, low string) (mods []string, base string, err error) {
	rest := low
	lastOrder := 0
	for {
		mod, after, ok := strings.Cut(rest, "+")
		if !ok {
			return mods, rest, nil
		}
		// A bare "+" or a trailing "+" after modifiers (e.g. "ctrl++") is the '+' key.
		if mod == "" && after == "" {
			return mods, "+", nil
		}
		order, isMod := modOrder[mod]
		if !isMod {
			return nil, "", fmt.Errorf("unknown modifier %q in key %q", mod, raw)
		}
		if order <= lastOrder {
			return nil, "", fmt.Errorf("modifiers in %q are out of order or repeated (use ctrl, alt, shift, meta, hyper, super)", raw)
		}
		lastOrder = order
		mods = append(mods, mod)
		if after == "+" {
			return mods, "+", nil
		}
		if after == "" {
			return nil, "", fmt.Errorf("key %q has no base key", raw)
		}
		rest = after
	}
}
