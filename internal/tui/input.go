package tui

import (
	"slices"
	"strings"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// input is a one-line text field. It draws its own cursor as a reverse-video
// cell, so it needs no blinking and no terminal cursor.
type input struct {
	val         []rune
	pos         int
	placeholder string
}

func newInput(value, placeholder string) input {
	r := []rune(value)
	return input{val: r, pos: len(r), placeholder: placeholder}
}

func (in *input) value() string { return string(in.val) }

func (in *input) set(v string) {
	in.val = []rune(v)
	in.pos = len(in.val)
}

// insert adds text at the cursor. Control characters and line breaks are
// dropped, so a paste stays on one line.
func (in *input) insert(s string) {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	r := []rune(s)
	in.val = slices.Insert(in.val, in.pos, r...)
	in.pos += len(r)
}

// key edits the field. It reports whether the key was used.
func (in *input) key(k tea.KeyPressMsg) bool {
	switch k.String() {
	case "left", "ctrl+b":
		if in.pos > 0 {
			in.pos--
		}
	case "right", "ctrl+f":
		if in.pos < len(in.val) {
			in.pos++
		}
	case "home", "ctrl+a":
		in.pos = 0
	case "end", "ctrl+e":
		in.pos = len(in.val)
	case "backspace", "ctrl+h":
		if in.pos > 0 {
			in.val = slices.Delete(in.val, in.pos-1, in.pos)
			in.pos--
		}
	case "delete", "ctrl+d":
		if in.pos < len(in.val) {
			in.val = slices.Delete(in.val, in.pos, in.pos+1)
		}
	case "ctrl+u":
		in.val = slices.Delete(in.val, 0, in.pos)
		in.pos = 0
	case "ctrl+k":
		in.val = in.val[:in.pos]
	case "ctrl+w", "alt+backspace":
		start := in.pos
		for start > 0 && in.val[start-1] == ' ' {
			start--
		}
		for start > 0 && in.val[start-1] != ' ' && in.val[start-1] != '/' {
			start--
		}
		in.val = slices.Delete(in.val, start, in.pos)
		in.pos = start
	default:
		if k.Text == "" || k.Mod&(tea.ModCtrl|tea.ModAlt|tea.ModSuper|tea.ModMeta|tea.ModHyper) != 0 {
			return false
		}
		in.insert(k.Text)
	}
	return true
}

// view draws the field in at most w terminal cells. A focused field scrolls
// horizontally by display cell width so the cursor stays visible even with
// wide East Asian or emoji characters.
func (in *input) view(w int, focused bool) string {
	if w <= 0 {
		return ""
	}
	if len(in.val) == 0 {
		ph := []rune(trunc(in.placeholder, w))
		if !focused {
			return sFaint.Render(string(ph))
		}
		if len(ph) == 0 || cells(string(ph[:1])) > w {
			return sPlain.Reverse(true).Render(" ")
		}
		return sPlain.Reverse(true).Render(string(ph[:1])) + sFaint.Render(string(ph[1:]))
	}
	if !focused {
		return ansi.Truncate(string(in.val), w, "")
	}
	cur := " "
	if in.pos < len(in.val) {
		cur = string(in.val[in.pos])
	}
	curW := cells(cur)
	if curW > w {
		cur, curW = " ", 1
	}
	beforeBudget := max(w-curW, 0)
	start, beforeW := in.pos, 0
	for i := in.pos - 1; i >= 0; i-- {
		rw := cells(string(in.val[i]))
		if beforeW+rw > beforeBudget {
			break
		}
		beforeW += rw
		start = i
	}
	afterBudget := max(w-beforeW-curW, 0)
	end, afterW := min(in.pos+1, len(in.val)), 0
	for i := in.pos + 1; i < len(in.val); i++ {
		rw := cells(string(in.val[i]))
		if afterW+rw > afterBudget {
			break
		}
		afterW += rw
		end = i + 1
	}
	before := string(in.val[start:in.pos])
	after := ""
	if in.pos+1 < end {
		after = string(in.val[in.pos+1 : end])
	}
	return before + sPlain.Reverse(true).Render(cur) + after
}
