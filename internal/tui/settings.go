package tui

import (
	"context"
	"fmt"
	"os"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/keymap"
)

// checkedSettingsBackend is implemented by backends that report config.toml
// warnings alongside loaded settings (docs/contributing/cli-spec.md 13.4).
type checkedSettingsBackend interface {
	LoadSettings() (client.Settings, string)
}

func readBackendSettings(be Backend) (client.Settings, string) {
	if cb, ok := be.(checkedSettingsBackend); ok {
		return cb.LoadSettings()
	}
	return be.Settings(), ""
}

// nextSettingsSeq allocates the next monotonic sequence number for an async
// settings reload so an older reload can never overwrite newer settings.
func (m *Model) nextSettingsSeq() uint64 {
	m.settingsSeq++
	return m.settingsSeq
}

// oldKeymapWarning returns a notice when km uses a retired keymap name, or "".
func oldKeymapWarning(km map[string]any) string {
	used := UsedOldKeymapNames(km)
	if len(used) == 0 {
		return ""
	}
	cur, _ := keymap.OldName(used[0])
	return fmt.Sprintf("%q is now %q in [keymap]", used[0], cur)
}

// applySettings applies a settings read with sequence number seq. When warn is
// non-empty, the launcher keeps its existing good settings and shows the
// warning once until a good read clears it (cli-spec 13.4).
func (m *Model) applySettings(s client.Settings, warn string, seq uint64) tea.Cmd {
	if seq < m.settingsSeq {
		return nil
	}
	m.settingsSeq = seq
	if warn != "" {
		if warn == m.configWarn {
			return nil
		}
		m.configWarn = warn
		return m.toastNext(toastWarning, sentence(warn), brand.Name+" config check")
	}
	oldMotion := m.settings.UI.Motion
	m.settings = s
	commands = withKeymap(registry(), m.settings.Keymap)
	if oldMotion != "" && s.UI.Motion != oldMotion {
		m.motion = motionOn(s.UI.Motion, os.Getenv)
	}
	if kw := oldKeymapWarning(s.Keymap); kw != "" {
		if kw == m.configWarn {
			return nil
		}
		m.configWarn = kw
		return m.toastNext(toastWarning, sentence(kw), brand.Name+" config check")
	}
	m.configWarn = ""
	return nil
}

// reloadSettingsCmd reads config.toml asynchronously and returns a settingsMsg
// tagged with a fresh sequence number.
func (m *Model) reloadSettingsCmd() tea.Cmd {
	be, seq := m.be, m.nextSettingsSeq()
	return m.bgCmd(func(context.Context) tea.Msg {
		s, warn := readBackendSettings(be)
		return settingsMsg{s: s, warn: warn, seq: seq}
	})
}

// refreshSettings re-reads config.toml synchronously before an action that
// uses settings (attach, start, resume), applying any good update or warning
// once while keeping the previous good settings on error.
func (m *Model) refreshSettings() (client.Settings, tea.Cmd) {
	seq := m.nextSettingsSeq()
	s, warn := readBackendSettings(m.be)
	cmd := m.applySettings(s, warn, seq)
	return m.settings, cmd
}
