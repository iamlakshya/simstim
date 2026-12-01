// Package screen renders session peek bytes through a virtual terminal model
// into cleaned cells and plain text lines (decision 0066, cli-spec 9.6). It
// stays independent of Bubble Tea so the CLI, the launcher and future API
// adapters share one screen renderer.
package screen

import (
	"io"
	"strings"
	"sync"

	uv "github.com/charmbracelet/ultraviolet"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/vt"

	"github.com/iamlakshya/simstim/internal/api"
)

// PeekBytes is how much of a session's newest output a peek reads.
const PeekBytes = 64 << 10

// Shot is a session's rendered screen grid as a terminal would show it.
type Shot struct {
	Lines  []uv.Line
	Bottom int // the last row worth showing: text or the cursor
	Blank  bool
}

// Render runs bytes through a terminal emulator of the session's size. The
// bytes are the tail of the session's output, so the first few may be the end
// of a cut sequence; the emulator shrugs those off.
func Render(data []byte, cols, rows int) *Shot {
	return renderWith(data, cols, rows, (*vt.Emulator).Write)
}

func renderWith(data []byte, cols, rows int, write func(*vt.Emulator, []byte) (int, error)) (shot *Shot) {
	// A preview is never worth a crash: odd bytes give an empty screen.
	defer func() {
		if recover() != nil {
			shot = &Shot{Blank: true}
		}
	}()
	if cols <= 0 || cols > 1000 {
		cols = 80
	}
	if rows <= 0 || rows > 500 {
		rows = 24
	}
	emu := vt.NewEmulator(cols, rows)
	// The emulator answers terminal queries through a pipe. Drain it, so a
	// query in the output cannot block the write.
	done := make(chan struct{})
	pw, _ := emu.InputPipe().(*io.PipeWriter)
	var stopOnce sync.Once
	stopDrain := func() {
		stopOnce.Do(func() {
			if pw != nil {
				_ = pw.Close()
			}
			<-done
		})
	}
	if pw != nil {
		go func() {
			_, _ = io.Copy(io.Discard, emu)
			close(done)
		}()
		defer stopDrain()
	} else {
		data = stripQueries(data)
		close(done)
	}
	_, _ = write(emu, data)
	stopDrain()

	shot = &Shot{Blank: true}
	for y := range rows {
		line := make(uv.Line, cols)
		for x := range cols {
			if c := emu.CellAt(x, y); c != nil {
				line[x] = *c
			} else {
				line[x] = uv.EmptyCell
			}
		}
		shot.Lines = append(shot.Lines, line)
		if strings.TrimSpace(line.String()) != "" {
			shot.Bottom, shot.Blank = y, false
		}
	}
	if pos := emu.CursorPosition(); !emu.CursorHidden() && pos.Y > shot.Bottom && pos.Y < rows {
		shot.Bottom = pos.Y
	}
	return shot
}

// stripQueries is the fallback when the emulator's reply pipe cannot be
// drained: it drops escape sequences, keeping the text.
func stripQueries(b []byte) []byte { return []byte(ansi.Strip(string(b))) }

// RenderPlain renders a session's peek bytes and returns one plain-text line
// for each row, without escape sequences and without trailing spaces
// (docs/contributing/cli-spec.md 9.6).
func RenderPlain(data []byte, cols, rows int) []string {
	shot := Render(data, cols, rows)
	out := make([]string, len(shot.Lines))
	for i, l := range shot.Lines {
		clean := make(uv.Line, len(l))
		for x, c := range l {
			c = CleanCell(c)
			c.Style = uv.Style{}
			clean[x] = c
		}
		out[i] = strings.TrimRight(ansi.Strip(clean.String()), " \t")
	}
	return out
}

// CleanCell removes characters that api.CleanText strips (including tag
// characters and OSC 8 hyperlinks) while keeping the cell's display width.
func CleanCell(c uv.Cell) uv.Cell {
	// An OSC 8 link's address and parameters are the session's text too,
	// and Render would send them to the terminal. The peek shows no links.
	c.Link = uv.Link{}
	clean := api.CleanText(c.Content, len(c.Content))
	if clean == c.Content {
		return c
	}
	if clean == "" || ansi.StringWidth(clean) != c.Width {
		clean = strings.Repeat(" ", max(c.Width, 0))
	}
	c.Content = clean
	return c
}
