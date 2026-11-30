package tui

import (
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/keymap"
)

// OldKeymapNames maps retired keymap command names to their current names
// during the deprecation window (docs/contributing/cli-spec.md 3 and 15.1).
var OldKeymapNames = keymap.OldNames

// UsedOldKeymapNames returns the sorted old keymap command names present in km.
func UsedOldKeymapNames(km map[string]any) []string {
	return keymap.UsedOldNames(km)
}

// withKeymap applies the user's [keymap] settings to the registry. A command's
// new keys keep the scope of its first default key. A retired command name in
// OldKeymapNames applies when the current name is not set.
func withKeymap(cmds []*command, km map[string]any) []*command {
	for _, c := range cmds {
		v, ok := keymap.Lookup(km, c.name())
		if !ok {
			continue
		}
		keys, keep := keymap.ParseKeys(v)
		if keep {
			continue
		}
		where := anywhere
		if len(c.keys) > 0 {
			where = c.keys[0].where
		}
		c.keys = nil
		for _, k := range keys {
			c.keys = append(c.keys, binding{key: k, where: where})
		}
	}
	return cmds
}

// KeyEntry is one line of the effective keymap.
type KeyEntry = keymap.Entry

// Keymap returns the effective keymap for the given settings.
func Keymap(s client.Settings) []KeyEntry {
	return keymap.Resolve(s.Keymap)
}

// KeymapCommands returns every launcher command name that [keymap] accepts,
// in sorted order.
func KeymapCommands() []string {
	return keymap.Commands()
}

// CheckKey checks whether raw is a key string that the launcher's keymap can
// parse and match against Bubble Tea v2 key presses (docs/contributing/cli-spec.md 13.2).
func CheckKey(raw string) error {
	return keymap.CheckKey(raw)
}
