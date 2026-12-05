package tui

import "github.com/iamlakshya/simstim/internal/keymap"

// bindDefaultCommands orders launcher command handlers and populates their
// default key bindings from keymap.DefaultCommands, keeping keymap as the sole
// source of truth for command names, order and defaults.
func bindDefaultCommands(specs []*command) []*command {
	byName := make(map[string]*command, len(specs))
	for _, c := range specs {
		byName[c.name()] = c
	}
	defs := keymap.DefaultCommands()
	out := make([]*command, 0, len(defs))
	for _, def := range defs {
		c, ok := byName[def.Command]
		if !ok {
			panic("tui: missing command handler for " + def.Command)
		}
		delete(byName, def.Command)
		if len(def.Keys) > 0 {
			c.keys = make([]binding, len(def.Keys))
			for i, k := range def.Keys {
				c.keys[i] = binding{key: k, where: c.defaultScope}
			}
		}
		out = append(out, c)
	}
	for name := range byName {
		panic("tui: command handler not in keymap.DefaultCommands: " + name)
	}
	return out
}

// withKeymap applies the user's [keymap] settings to the registry. A command's
// new keys keep its default scope. A retired command name applies when the
// current name is not set.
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
		where := c.defaultScope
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
