package tui

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

func formatPolicyHostPort(host string, port int) string {
	if port <= 0 {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func formatRuleTargetForLayer(h api.HeldRequest) string {
	if h.Port == 0 || h.Port == 443 {
		return h.Host
	}
	return formatPolicyHostPort(h.Host, h.Port)
}

func (p *policySheet) view(m *Model) string {
	w := m.dialogWidth()
	cw := w - 4
	title := "Policy · " + p.sessionName
	right := p.headerSummary()
	hints := p.footerHints()

	var body []string
	switch {
	case p.loading && p.snap == nil:
		body = []string{sKey.Render(m.spinner()) + " " + sFaint.Render("Loading session policy…")}
	case p.err != nil && p.snap == nil:
		body = errorLines(p.err, cw)
	case p.snap != nil:
		body = p.renderSnapshotBody(m, cw)
	}
	return sheet(w, title, sFaint.Render(right), hints, body, toneNormal)
}

func (p *policySheet) headerSummary() string {
	if p.snap == nil {
		return ""
	}
	var parts []string
	for _, s := range []string{
		api.CleanText(p.snap.Level, 32),
		api.CleanText(p.snap.Preset, 64),
		api.CleanText(p.snap.Unknown, 32),
		api.CleanText(p.snap.Profile, 64),
	} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, dot)
}

func (p *policySheet) footerHints() []hint {
	if p.snap == nil || p.err != nil {
		return []hint{{"esc", "close"}}
	}
	if p.staleErr != nil {
		return []hint{{"ctrl+r", "refresh"}, {"esc", "close"}}
	}
	row, ok := p.selectedRow()
	if !ok {
		return []hint{{"ctrl+r", "refresh"}, {"esc", "close"}}
	}
	if row.kind == policyRowHeld {
		hints := []hint{{"o", "once"}, {"enter", "session"}}
		if p.snap.Repo != "" {
			hints = append(hints, hint{"r", "repo"})
		}
		if p.snap.Profile != "" {
			hints = append(hints, hint{"f", "profile"})
		}
		hints = append(hints, hint{"x", "refuse"}, hint{"ctrl+r", "refresh"}, hint{"esc", "close"})
		return hints
	}
	var hints []hint
	if row.rule.Removable {
		hints = append(hints, hint{"del", "remove"})
	}
	hints = append(hints, hint{"ctrl+r", "refresh"}, hint{"esc", "close"})
	return hints
}

func (p *policySheet) renderSnapshotBody(m *Model, cw int) []string {
	var head []string
	if p.staleErr != nil {
		msg, _ := errText(p.staleErr)
		head = append(head, sWarning.Render(trunc("Stale view: "+msg+" (Ctrl+R to refresh)", cw)))
	}
	if p.snap.AskPaused {
		limit := p.snap.RefusalLimit
		if limit <= 0 {
			limit = api.HoldRefusalLimit
		}
		head = append(head, sWarning.Render(trunc(fmt.Sprintf("● Paused asking after %d refusals in 10m; new unknown hosts are refused.", limit), cw)))
	}
	if len(p.rows) == 0 {
		head = append(head, sFaint.Render("No held requests or rules."))
		return head
	}

	type lineItem struct {
		rowIdx int
		text   string
	}
	var items []lineItem
	now := m.now()
	heldCount := len(p.snap.Held)
	if heldCount > 0 {
		items = append(items, lineItem{rowIdx: -1, text: sWarning.Render("Held requests")})
		for i := range heldCount {
			items = append(items, lineItem{rowIdx: i, text: p.renderHeldRow(p.rows[i].held, i == p.sel, now, cw)})
		}
	}
	if len(p.snap.Rules) > 0 {
		if len(items) > 0 {
			items = append(items, lineItem{rowIdx: -1, text: ""})
		}
		lastDoor := ""
		for j, r := range p.snap.Rules {
			door := api.CleanText(r.Door, 32)
			if door == "" {
				door = api.DefaultPolicyDoor
			}
			if door != lastDoor {
				items = append(items, lineItem{rowIdx: -1, text: sFaint.Render("Rules · " + door)})
				lastDoor = door
			}
			idx := heldCount + j
			items = append(items, lineItem{rowIdx: idx, text: p.renderRuleRow(r, idx == p.sel, cw)})
		}
	}

	listH := max(m.height-10-len(head), 3)
	selLine := 0
	for i, it := range items {
		if it.rowIdx == p.sel {
			selLine = i
			break
		}
	}
	if selLine < p.top {
		p.top = selLine
	}
	if selLine >= p.top+listH {
		p.top = selLine - listH + 1
	}
	if p.top > max(len(items)-listH, 0) {
		p.top = max(len(items)-listH, 0)
	}
	out := append([]string(nil), head...)
	if len(out) > 0 {
		out = append(out, "")
	}
	for i := p.top; i < len(items) && i < p.top+listH; i++ {
		out = append(out, items[i].text)
	}
	return out
}

func (p *policySheet) renderHeldRow(h api.HeldRequest, selected bool, now time.Time, cw int) string {
	idCol := fit(api.CleanText(h.ID, 12), 5)
	wait := "waiting for retry"
	if h.Waiting > 0 {
		wait = fmt.Sprintf("%d waiting", h.Waiting)
	}
	rem := formatPolicyRemaining(h.ExpiresAt.Sub(now))
	right := wait + dot + rem

	rightW := cells(right)
	avail := max(cw-2-cells(idCol)-1-rightW-2, 10)
	hostFitted := fit(renderBoldRegistrableHost(h, avail), avail)
	return marker(selected) + listRow(selected,
		seg{idCol, sWarning},
		seg{" ", sPlain},
		seg{hostFitted, sPlain},
		seg{"  ", sPlain},
		seg{right, sFaint},
	)
}

func renderBoldRegistrableHost(h api.HeldRequest, avail int) string {
	prefix, bold, portSuffix, asciiNote := grant.FormatDisplayParts(api.CleanText(h.Host, 255), h.Port)
	if asciiNote != "" {
		asciiFull := asciiNote + portSuffix
		note := " (" + asciiFull + ")"
		uniFull := prefix + bold
		if cells(uniFull)+cells(note) <= avail {
			var b strings.Builder
			if prefix != "" {
				b.WriteString(sWarning.Render(prefix))
			}
			b.WriteString(sWarning.Bold(true).Render(bold))
			b.WriteString(sWarning.Render(note))
			return b.String()
		}
		if rem := avail - cells(note); rem >= 4 {
			return renderPrefixBold(prefix, bold, "", rem) + sWarning.Render(note)
		}
		return sWarning.Bold(true).Render(trunc(asciiFull, avail))
	}
	return renderPrefixBold(prefix, bold, portSuffix, avail)
}

// renderPrefixBold renders prefix + bold registrable domain + portSuffix within
// avail cells, truncating prefix from the left so an attacker-controlled long
// subdomain can never push the bold registrable domain off screen (spec 9.1).
func renderPrefixBold(prefix, bold, portSuffix string, avail int) string {
	if avail <= 0 {
		return ""
	}
	regSuffix := bold + portSuffix
	if cells(prefix)+cells(regSuffix) <= avail {
		var b strings.Builder
		if prefix != "" {
			b.WriteString(sWarning.Render(prefix))
		}
		b.WriteString(sWarning.Bold(true).Render(bold))
		if portSuffix != "" {
			b.WriteString(sWarning.Render(portSuffix))
		}
		return b.String()
	}
	if remPrefix := avail - cells(regSuffix); remPrefix >= 1 {
		var b strings.Builder
		if prefix != "" {
			b.WriteString(sWarning.Render(truncLeft(prefix, remPrefix)))
		}
		b.WriteString(sWarning.Bold(true).Render(bold))
		if portSuffix != "" {
			b.WriteString(sWarning.Render(portSuffix))
		}
		return b.String()
	}
	if cells(bold) <= avail {
		var b strings.Builder
		b.WriteString(sWarning.Bold(true).Render(bold))
		if remPort := avail - cells(bold); remPort > 0 && portSuffix != "" {
			b.WriteString(sWarning.Render(trunc(portSuffix, remPort)))
		}
		return b.String()
	}
	return sWarning.Bold(true).Render(truncLeft(bold, avail))
}

func truncLeft(s string, maxCells int) string {
	if maxCells <= 0 {
		return ""
	}
	if cells(s) <= maxCells {
		return s
	}
	if maxCells == 1 {
		return "…"
	}
	runes := []rune(s)
	used := 1 // leading ellipsis
	start := len(runes)
	for i := len(runes) - 1; i >= 0; i-- {
		w := cells(string(runes[i]))
		if used+w > maxCells {
			break
		}
		used += w
		start = i
	}
	return "…" + string(runes[start:])
}

func (p *policySheet) renderRuleRow(r api.PolicyRule, selected bool, cw int) string {
	action := fit(api.CleanText(r.Action, 10), 6)
	layer := api.CleanText(r.Layer, 40)
	if r.Once > 0 {
		layer = fmt.Sprintf("%s · once:%d", layer, r.Once)
	}
	target := api.CleanText(r.Target, 255)
	avail := max(cw-2-cells(action)-1-cells(layer)-2, 10)
	return marker(selected) + listRow(selected,
		seg{action, sBold},
		seg{" ", sPlain},
		seg{fit(trunc(target, avail), avail), sPlain},
		seg{"  ", sPlain},
		seg{layer, sFaint},
	)
}

func formatPolicyRemaining(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	m := int(d / time.Minute)
	s := int((d % time.Minute) / time.Second)
	if s == 0 {
		return fmt.Sprintf("%dm", m)
	}
	return fmt.Sprintf("%dm%ds", m, s)
}
