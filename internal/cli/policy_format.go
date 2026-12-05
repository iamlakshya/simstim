package cli

import (
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

func printPolicySnapshot(w io.Writer, snap api.PolicySnapshot) error {
	ew := &errWriter{w: w}
	printPolicyHeader(ew, snap)
	printPolicyLockedKeys(ew, snap.LockedKeys)
	if snap.AskPaused {
		limit := snap.RefusalLimit
		if limit <= 0 {
			limit = api.HoldRefusalLimit
		}
		fmt.Fprintf(ew, "Paused asking after %d refusals in 10m; new unknown hosts are refused.\n", limit)
	}
	printPolicyHeld(ew, snap.Held)
	printPolicyRules(ew, snap.Rules, len(snap.Held) == 0)
	return ew.err
}

func printPolicyHeader(w io.Writer, snap api.PolicySnapshot) {
	var hdr []string
	if snap.Level != "" {
		hdr = append(hdr, formatPolicyHeaderVal("wall", snap.Level, snap.ValueSources["sandbox.wall"]))
	}
	if snap.Preset != "" {
		hdr = append(hdr, formatPolicyHeaderVal("preset", snap.Preset, snap.ValueSources["sandbox.preset"]))
	}
	if snap.Unknown != "" {
		hdr = append(hdr, formatPolicyHeaderVal("unknown", snap.Unknown, snap.ValueSources["network.unknown"]))
	}
	if snap.Profile != "" {
		hdr = append(hdr, "profile: "+client.CleanLine(snap.Profile))
	}
	if len(snap.RepoSections) > 0 {
		cleaned := make([]string, len(snap.RepoSections))
		for i, rs := range snap.RepoSections {
			cleaned[i] = client.CleanLine(rs)
		}
		hdr = append(hdr, "repos: "+strings.Join(cleaned, ", "))
	} else if snap.Repo != "" {
		hdr = append(hdr, "repo: "+client.CleanLine(snap.Repo))
	}
	if len(hdr) > 0 {
		fmt.Fprintln(w, strings.Join(hdr, "  "))
	}
}

func printPolicyLockedKeys(w io.Writer, locked map[string]string) {
	if len(locked) == 0 {
		return
	}
	keys := make([]string, 0, len(locked))
	for k := range locked {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintln(w, "\nLocked values:")
	for _, k := range keys {
		fmt.Fprintf(w, "  %-24s lock:%s\n", client.CleanLine(k), client.CleanLine(locked[k]))
	}
}

func printPolicyHeld(w io.Writer, held []api.HeldRequest) {
	if len(held) == 0 {
		return
	}
	fmt.Fprintln(w, "\nHeld requests:")
	now := time.Now()
	for _, h := range held {
		addr := formatHeldHostPort(h.Host, h.Port)
		if h.UnicodeHost != "" && !strings.EqualFold(h.UnicodeHost, h.Host) {
			addr = fmt.Sprintf("%s (%s)", h.UnicodeHost, addr)
		}
		wait := "waiting for retry"
		if h.Waiting > 0 {
			wait = fmt.Sprintf("%d waiting", h.Waiting)
		}
		rem := formatRemaining(h.ExpiresAt.Sub(now))
		fmt.Fprintf(w, "  %-8s %-36s %-18s expires in %s\n", shown(h.ID), shown(addr), wait, rem)
	}
}

func printPolicyRules(w io.Writer, rules []api.PolicyRule, noHeld bool) {
	if len(rules) == 0 {
		if noHeld {
			fmt.Fprintln(w, "No rules.")
		}
		return
	}
	var netRules, pushRules []api.PolicyRule
	otherDoors := map[string][]api.PolicyRule{}
	var otherOrder []string
	for _, r := range rules {
		switch r.Door {
		case "", api.DefaultPolicyDoor:
			netRules = append(netRules, r)
		case string(api.DoorPush):
			pushRules = append(pushRules, r)
		default:
			if _, ok := otherDoors[r.Door]; !ok {
				otherOrder = append(otherOrder, r.Door)
			}
			otherDoors[r.Door] = append(otherDoors[r.Door], r)
		}
	}
	now := time.Now()
	if len(netRules) > 0 {
		fmt.Fprintln(w, "\nRules (net):")
		printPolicyRuleRows(w, netRules, now)
	}
	if len(pushRules) > 0 {
		fmt.Fprintln(w, "\nRules (push):")
		printPolicyRuleRows(w, pushRules, now)
	}
	for _, door := range otherOrder {
		fmt.Fprintf(w, "\nRules (%s):\n", shown(door))
		printPolicyRuleRows(w, otherDoors[door], now)
	}
}

func printPolicyRuleRows(w io.Writer, rules []api.PolicyRule, now time.Time) {
	for _, r := range rules {
		extra := ""
		if r.Once > 0 {
			extra += fmt.Sprintf("  (once:%d)", r.Once)
		} else if r.ExpiresAt != nil {
			rem := formatRemaining(r.ExpiresAt.Sub(now))
			extra += "  (for:" + rem + ")"
		}
		if len(r.Tools) > 0 {
			cleaned := make([]string, len(r.Tools))
			for i, t := range r.Tools {
				cleaned[i] = shown(t)
			}
			extra += fmt.Sprintf("  (tools:%s)", strings.Join(cleaned, ","))
		}
		fmt.Fprintf(w, "  %-8s %-6s %-32s %s%s\n", shown(r.ID), shown(r.Action), shown(r.Target), shown(r.Layer), extra)
	}
}

func formatPolicyHeaderVal(name, val, src string) string {
	val = client.CleanLine(val)
	if src != "" {
		return fmt.Sprintf("%s: %s (%s)", name, val, client.CleanLine(src))
	}
	return name + ": " + val
}

func printPolicyCheck(w io.Writer, dec grant.Decision) error {
	ew := &errWriter{w: w}
	action := client.CleanLine(dec.Action)
	door := client.CleanLine(dec.Door)
	target := client.CleanLine(dec.Target)
	layer := client.CleanLine(dec.Layer)
	switch {
	case dec.RuleID != "":
		fmt.Fprintf(ew, "%s  %s %s  rule=%s (%s)  layer=%s\n",
			action, door, target, client.CleanLine(dec.RuleID), client.CleanLine(dec.Rule), layer)
	case dec.Rule != "" && showPolicyCheckReason(dec):
		fmt.Fprintf(ew, "%s  %s %s  rule=%s  layer=%s  (%s)\n",
			action, door, target, client.CleanLine(dec.Rule), layer, client.CleanLine(dec.Reason))
	case dec.Rule != "":
		fmt.Fprintf(ew, "%s  %s %s  rule=%s  layer=%s\n",
			action, door, target, client.CleanLine(dec.Rule), layer)
	default:
		fmt.Fprintf(ew, "%s  %s %s  layer=%s  (%s)\n",
			action, door, target, layer, client.CleanLine(dec.Reason))
	}
	if dec.Note != "" {
		fmt.Fprintf(ew, "note: %s\n", client.CleanLine(dec.Note))
	}
	return ew.err
}

func showPolicyCheckReason(dec grant.Decision) bool {
	if dec.Reason == "" {
		return false
	}
	return dec.Rule == "range" || dec.Rule == "invalid" || strings.HasPrefix(dec.Rule, "gateway:")
}

func formatHeldHostPort(host string, port int) string {
	if port <= 0 {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func formatRemaining(d time.Duration) string {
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
