package tui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
)

// Settings open in $VISUAL / $EDITOR.

type editorDoneMsg struct{ err error }

func (m *Model) settingsPath() string {
	if m.eng != nil && m.eng.Store() != nil {
		return m.eng.Store().SettingsPath()
	}
	return filepath.Join(client.ConfigDir(), "config.toml")
}

// splitEditorCommand splits a shell-style $VISUAL or $EDITOR string into argv
// words, honouring single quotes, double quotes and backslash escapes so
// editor paths containing spaces (for example on macOS) and quoted flags run.
func splitEditorCommand(raw string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	var quote byte
	escaped := false

	for i := range len(raw) {
		c := raw[i]
		if escaped {
			cur.WriteByte(c)
			inToken = true
			escaped = false
			continue
		}
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			inToken = true
			continue
		}
		if quote == '"' {
			switch c {
			case '"':
				quote = 0
			case '\\':
				if i+1 < len(raw) {
					next := raw[i+1]
					if next == '"' || next == '\\' || next == '$' || next == '`' {
						escaped = true
						continue
					}
				}
				cur.WriteByte(c)
			default:
				cur.WriteByte(c)
			}
			inToken = true
			continue
		}
		switch c {
		case '\\':
			escaped = true
			inToken = true
		case '\'', '"':
			quote = c
			inToken = true
		case ' ', '\t', '\r', '\n':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if escaped || quote != 0 {
		return nil, &client.UserError{
			Msg:  "the editor command has an unclosed quote or trailing escape",
			Hint: "Fix $VISUAL or $EDITOR so quotes are balanced.",
			Code: "editor_failed",
		}
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func (m *Model) openSettings() tea.Cmd {
	path := m.settingsPath()
	editor := os.Getenv("VISUAL")
	if editor == "" {
		editor = os.Getenv("EDITOR")
	}
	if editor == "" {
		editor = "vi"
	}
	argv, err := splitEditorCommand(editor)
	if err != nil {
		return m.toastErr(err)
	}
	if len(argv) == 0 {
		return m.toastErr(&client.UserError{
			Msg:  "the editor command is empty",
			Hint: "Set $EDITOR or $VISUAL to an editor command.",
			Code: "editor_failed",
		})
	}
	fallbackCtx := m.rootContext()
	x := &funcExec{runCtx: func(execCtx context.Context, in, out *os.File) error {
		ctx := execCtx
		if ctx == nil || ctx == context.Background() {
			if fallbackCtx != nil {
				ctx = fallbackCtx
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("make %s: %w", filepath.Dir(path), err)
		}
		// The user's own editor, from their $VISUAL or $EDITOR; no timeout,
		// since they edit for as long as they like.
		cmd := exec.CommandContext(ctx, argv[0], append(argv[1:], path)...) //nolint:gosec // G702: see above
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, out
		return cmd.Run()
	}}
	return m.execWithInput(x, func(err error) tea.Msg {
		if err != nil {
			err = &client.UserError{Msg: "the editor failed: " + err.Error(), Hint: "Set $EDITOR, or edit " + path + " by hand.", Code: "editor_failed"}
		}
		return editorDoneMsg{err: err}
	})
}

// onEditorDone reloads the settings after the editor closes.
func (m *Model) onEditorDone(msg editorDoneMsg) tea.Cmd {
	reload := m.reloadSettingsCmd()
	if msg.err != nil {
		return tea.Batch(reload, m.toastErr(msg.err))
	}
	return reload
}
