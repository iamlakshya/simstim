package tui

import (
	"slices"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
)

// Keys (docs/contributing/ux-spec.md 2.7): ? (or the key bound to
// view: shortcuts) opens a sheet of every key that works here, built from the
// live registry, so a rebound key shows its new name.

type helpSheet struct{}

func (h *helpSheet) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	ks := k.String()
	switch ks {
	case "esc", "q", "enter":
		m.modal = nil
		return nil
	}
	if m.cmdMatches("view: shortcuts", ks) {
		m.modal = nil
	}
	return nil
}

func (h *helpSheet) view(m *Model) string {
	w := m.dialogWidth()
	return sheet(w, "Keys", "", []hint{{"esc", "close"}}, m.helpLines(w-4), toneNormal)
}

// claimedKeys returns the effective key strings claimed by commands in the
// current screen and host state so fallback navigation hints omit overridden
// keys.
func (m *Model) claimedKeys() map[string]bool {
	claimed := map[string]bool{}
	for _, c := range m.cmds() {
		if len(m.hosts) == 0 && !c.firstRun {
			continue
		}
		for _, b := range c.keys {
			if c.applies(m, b) {
				claimed[b.key] = true
			}
		}
	}
	return claimed
}

func moveKeysLabel(claimed map[string]bool) string {
	var arrows, vim strings.Builder
	if !claimed["up"] {
		arrows.WriteString("↑")
	}
	if !claimed["down"] {
		arrows.WriteString("↓")
	}
	if !claimed["j"] {
		vim.WriteByte('j')
	}
	if !claimed["k"] {
		vim.WriteByte('k')
	}
	switch {
	case arrows.Len() > 0 && vim.Len() > 0:
		return arrows.String() + " " + vim.String()
	case arrows.Len() > 0:
		return arrows.String()
	default:
		return vim.String()
	}
}

func jumpKeysLabel(claimed map[string]bool) string {
	var parts []string
	start := 0
	flush := func(end int) {
		if start == 0 {
			return
		}
		if start == end {
			parts = append(parts, strconv.Itoa(start))
		} else {
			parts = append(parts, strconv.Itoa(start)+"–"+strconv.Itoa(end))
		}
		start = 0
	}
	for d := 1; d <= 9; d++ {
		if !claimed[strconv.Itoa(d)] {
			if start == 0 {
				start = d
			}
		} else {
			flush(d - 1)
		}
	}
	flush(9)
	return strings.Join(parts, " ")
}

// helpItems are the keys that work on this screen.
func (m *Model) helpItems() [][2]string {
	var items [][2]string
	if len(m.hosts) > 0 {
		claimed := m.claimedKeys()
		if mv := moveKeysLabel(claimed); mv != "" {
			items = append(items, [2]string{mv, "move"})
		}
		if jp := jumpKeysLabel(claimed); jp != "" {
			items = append(items, [2]string{jp, "open that row"})
		}
		if m.screen == scrSessions && !claimed["esc"] {
			items = append(items, [2]string{"esc", "back to hosts"})
		}
	}
	for _, c := range m.cmds() {
		// The sheet leaves out its own key: it is open already.
		if c.hidden || len(m.hosts) == 0 && !c.firstRun || c.name() == "view: shortcuts" {
			continue
		}
		var keys []string
		for _, b := range c.keys {
			if c.applies(m, b) && !slices.Contains(keys, keyName(b.key)) {
				keys = append(keys, keyName(b.key))
			}
		}
		if len(keys) == 0 {
			continue
		}
		words := c.short
		if words == "" {
			words = c.verb
		}
		items = append(items, [2]string{strings.Join(keys, " "), words})
	}
	if k := m.cmdKey("view: commands"); k != "" {
		items = append(items, [2]string{k, "commands"})
	}
	return append(items, [2]string{"ctrl+c ctrl+c", "quit"})
}

// helpLines lays the keys out in two columns, or one when narrow.
func (m *Model) helpLines(cw int) []string {
	items := m.helpItems()
	keyW := 0
	for _, it := range items {
		keyW = max(keyW, cells(it[0]))
	}
	keyW = min(keyW, 13)
	cell := func(it [2]string, w int) string {
		return sKey.Render(fit(it[0], keyW)) + "  " + sFaint.Render(trunc(it[1], max(w-keyW-2, 1)))
	}
	if cw < 64 {
		out := make([]string, len(items))
		for i, it := range items {
			out[i] = cell(it, cw)
		}
		return out
	}
	colW := cw / 2
	half := (len(items) + 1) / 2
	var out []string
	for i := range half {
		l := fit(cell(items[i], colW-2), colW)
		if i+half < len(items) {
			l += cell(items[i+half], cw-colW)
		}
		out = append(out, l)
	}
	return out
}
