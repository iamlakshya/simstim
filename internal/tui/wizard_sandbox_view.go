package tui

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

func (w *wizard) sandboxesView(m *Model, cw int) ([]string, []hint) {
	body := []string{
		"",
		sBold.Render("Sandboxes on " + w.host.Name),
		"",
	}
	body = append(body, w.checkLines(m, cw)...)
	if w.run {
		return body, []hint{{"esc", "close"}}
	}
	if w.err != nil {
		return body, []hint{{"enter", "try again"}, {"s", "continue"}, {"esc", "close"}}
	}
	if w.rootPlan.UnlocksLevel != "" && len(w.rootPlan.Steps) > 0 {
		body = append(body, "")
		msg := fmt.Sprintf("An optional one-time root step unlocks %s walls on %s.", w.rootPlan.UnlocksLevel, w.host.Name)
		body = append(body, wrap(msg, cw)...)
		return body, []hint{{"enter", "root step"}, {"s", "skip"}, {"esc", "close"}}
	}
	return body, []hint{{"enter", "next"}, {"esc", "close"}}
}

func (w *wizard) rootStepView(cw int) ([]string, []hint) {
	body := []string{
		"",
		sBold.Render("One step needs root on " + w.host.Name + ". It does only this:"),
		"",
	}
	for i, st := range w.rootPlan.Steps {
		tag := ""
		if st.MachineWide {
			tag = " [machine-wide]"
		}
		head := fmt.Sprintf("  %d %-11s %s%s", i+1, st.ID, st.Command, tag)
		body = append(body, trunc(head, cw))
		detail := strings.TrimSuffix(st.Why, ".")
		if st.Undo != "" {
			detail += " · undo: " + st.Undo
		}
		body = append(body, strings.Repeat(" ", 16)+sFaint.Render(trunc(detail, max(cw-16, 10))))
	}
	body = append(body, "")
	summary := fmt.Sprintf("SHA-256 %s. You type your password into sudo, not into %s.",
		shortRootSHA(w.rootPlan.ScriptSHA256), brand.Name)
	body = append(body, wrap(sFaint.Render(summary), cw)...)
	if w.rootNote != "" {
		body = append(body, "")
		body = append(body, wrap(w.rootNote, cw)...)
	}
	if w.rootConfirm {
		body = append(body,
			"",
			sBold.Render(w.rootStepConfirmPrompt()),
			"  "+w.rootIn.view(max(cw-2, 10), true),
		)
		return body, []hint{{"enter", "run with sudo"}, {"esc", "cancel"}}
	}
	if w.run {
		return body, []hint{{"esc", "back"}}
	}
	if w.rootPendingSave != nil {
		return body, []hint{{"enter", "retry saving record"}, {"s", "continue"}, {"esc", "back"}}
	}
	if !w.rootStepCanRun() {
		return body, []hint{{"enter", "print for the owner"}, {"s", "skip"}, {"esc", "back"}}
	}
	if w.rootStepDefaultRun() {
		return body, []hint{{"enter", "run with sudo"}, {"p", "print for the owner"}, {"s", "skip"}, {"esc", "back"}}
	}
	return body, []hint{{"enter", "print for the owner"}, {"r", "run with sudo"}, {"s", "skip"}, {"esc", "back"}}
}
