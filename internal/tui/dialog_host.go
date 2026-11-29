package tui

import (
	"strings"

	"github.com/iamlakshya/simstim/internal/client"
)

func (d *newSession) isAuto() bool { return d.host == client.HostAuto }

func newSessionDialogAuto(m *Model) *newSession {
	d := &newSession{
		host:    client.HostAuto,
		choices: autoAgentChoices(m),
		command: newInput("", "a command, for example aider --model sonnet"),
		folder:  newInput("~", "~"),
		name:    newInput("", "the folder name"),
	}
	d.hostChoices, d.hi = hostChoicesFor(m, client.HostAuto)
	return d
}

func hostChoicesFor(m *Model, initial string) (choices []string, idx int) {
	if len(m.hosts) > 1 || initial == client.HostAuto {
		choices = append(choices, client.HostAuto)
	}
	for _, hc := range m.hosts {
		choices = append(choices, hc.name())
	}
	for i, name := range choices {
		if name == initial {
			return choices, i
		}
	}
	return choices, 0
}

func (d *newSession) hostKey(m *Model, ks string) {
	if len(d.hostChoices) <= 1 {
		return
	}
	switch ks {
	case "left", "h":
		if d.hi > 0 {
			d.hi--
			d.applyHostChoice(m)
		}
	case "right", "l":
		if d.hi < len(d.hostChoices)-1 {
			d.hi++
			d.applyHostChoice(m)
		}
	case "space":
		d.hi = (d.hi + 1) % len(d.hostChoices)
		d.applyHostChoice(m)
	}
}

func (d *newSession) applyHostChoice(m *Model) {
	if d.hi < 0 || d.hi >= len(d.hostChoices) {
		return
	}
	d.host = d.hostChoices[d.hi]
	d.err = nil
	d.suggest, d.hints, d.si = nil, false, 0
	if d.isAuto() {
		d.floor = ""
		d.choices = autoAgentChoices(m)
		d.finding = false
		d.ai = 0
		return
	}
	if h := m.hostByName(d.host); h != nil {
		d.floor = strings.TrimSpace(h.host.WallFloor)
		d.choices = agentChoices(h.info)
		d.finding = h.info == nil
		d.ai = 0
		want := m.lastAgent[h.name()]
		for i, c := range d.choices {
			if c.installed && c.kind == want {
				d.ai = i
			}
		}
	}
}

func (d *newSession) hostRow(w int) string {
	var b strings.Builder
	used := 0
	for i, name := range d.hostChoices {
		chip := " " + name + " "
		n := cells(chip)
		if used+n > w {
			b.WriteString(sFaint.Render("…"))
			break
		}
		switch {
		case i == d.hi && d.field == 6:
			b.WriteString(listRow(true, seg{chip, sBold}))
		case i == d.hi:
			b.WriteString(sBold.Render(chip))
		default:
			b.WriteString(sFaint.Render(chip))
		}
		used += n
	}
	return b.String()
}
