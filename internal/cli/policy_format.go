package cli

import (
	"fmt"
	"io"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

// Test hooks for push-grant visibility checks.
var (
	checkPushGrant    = client.CheckPushGrant
	resolveForgeToken = client.ResolveForgeToken
)

func parseModelToolFlags(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, entry := range raw {
		for part := range strings.SplitSeq(entry, ",") {
			name := strings.TrimSpace(part)
			if name == "" {
				continue
			}
			if !api.ValidModelToolGrant(name) {
				return nil, &client.UserError{
					Msg:  fmt.Sprintf("unknown model tool grant %q", name),
					Hint: "Use web_fetch, web_search, code_execution, mcp, url_content or files.",
					Code: "bad_value",
					Kind: client.KindUsage,
				}
			}
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	if len(out) == 0 {
		return nil, &client.UserError{
			Msg:  "--tools needs at least one tool name",
			Hint: "Use web_fetch, web_search, code_execution, mcp, url_content or files.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	return out, nil
}

func checkPolicyFlagConflicts(door string, once, hasFor, public, hasTools bool) error {
	if public && door != string(api.DoorPush) {
		return &client.UserError{
			Msg:  "--public applies only to the push door",
			Hint: brand.Name + " policy allow push github.com/owner/repo --in my-vps/auth-fix --public",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if hasTools && door != api.DefaultPolicyDoor {
		return &client.UserError{
			Msg:  "--tools applies only to the net door",
			Hint: brand.Name + " policy allow api.anthropic.com --tools web_fetch --in my-vps/auth-fix",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if once && (door != api.DefaultPolicyDoor || hasTools) {
		return &client.UserError{
			Msg:  "--once applies only to plain net allow rules",
			Hint: "Leave out --once; only plain net allow rules (without --tools) take --once.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if hasFor && (door != api.DefaultPolicyDoor || hasTools) {
		return &client.UserError{
			Msg:  "--for applies only to plain net allow rules",
			Hint: "Leave out --for; only plain net allow rules (without --tools) take --for.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	return nil
}

func verifyPushGrantOnLaptop(cmd *cobra.Command, normRepo string, chosen resolvedLayer, public bool) error {
	var token string
	if !public {
		if pt, err := client.ParsePushTarget(normRepo); err == nil {
			token = resolveForgeToken(cmd.Context(), client.LoadSettings(), pt.Host, secretTerminal(cmd))
		}
	}
	_, err := checkPushGrant(cmd.Context(), normRepo, client.PushCheckOptions{
		Public:    public,
		ScopeHint: chosen.flagHint(),
		Token:     token,
	})
	return err
}

func printPolicySnapshot(w io.Writer, snap api.PolicySnapshot) {
	printPolicyHeader(w, snap)
	printPolicyLockedKeys(w, snap.LockedKeys)
	if snap.AskPaused {
		limit := snap.RefusalLimit
		if limit <= 0 {
			limit = api.HoldRefusalLimit
		}
		fmt.Fprintf(w, "Paused asking after %d refusals in 10m; new unknown hosts are refused.\n", limit)
	}
	printPolicyHeld(w, snap.Held)
	printPolicyRules(w, snap.Rules, len(snap.Held) == 0)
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
		hdr = append(hdr, "profile: "+snap.Profile)
	}
	if len(snap.RepoSections) > 0 {
		hdr = append(hdr, "repos: "+strings.Join(snap.RepoSections, ", "))
	} else if snap.Repo != "" {
		hdr = append(hdr, "repo: "+snap.Repo)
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
		fmt.Fprintf(w, "  %-24s lock:%s\n", k, locked[k])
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
			extra += fmt.Sprintf("  (tools:%s)", strings.Join(r.Tools, ","))
		}
		fmt.Fprintf(w, "  %-8s %-6s %-32s %s%s\n", shown(r.ID), shown(r.Action), shown(r.Target), shown(r.Layer), extra)
	}
}

func appendModelToolRuleList(rules []api.PolicyRule, layerKind, layerName string, m map[string][]string) []api.PolicyRule {
	if len(m) == 0 {
		return rules
	}
	layer := layerKind
	if layerName != "" {
		layer = layerKind + ":" + layerName
	}
	hosts := make([]string, 0, len(m))
	for h := range m {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		tools := append([]string(nil), m[h]...)
		if len(tools) == 0 {
			continue
		}
		slices.Sort(tools)
		rules = append(rules, api.PolicyRule{
			ID:        api.PolicyRuleID(layerKind, layerName, "allow", api.DefaultPolicyDoor, strings.ToLower(strings.TrimSpace(h)), "tools="+strings.Join(tools, ",")),
			Action:    "allow",
			Door:      api.DefaultPolicyDoor,
			Target:    h,
			Layer:     layer,
			Tools:     tools,
			Removable: false,
		})
	}
	return rules
}

func formatPolicyHeaderVal(name, val, src string) string {
	if src != "" {
		return fmt.Sprintf("%s: %s (%s)", name, val, src)
	}
	return name + ": " + val
}

func printPolicyCheck(w io.Writer, dec grant.Decision) {
	switch {
	case dec.RuleID != "":
		fmt.Fprintf(w, "%s  %s %s  rule=%s (%s)  layer=%s\n",
			dec.Action, dec.Door, client.CleanLine(dec.Target), dec.RuleID, client.CleanLine(dec.Rule), dec.Layer)
	case dec.Rule != "" && showPolicyCheckReason(dec):
		fmt.Fprintf(w, "%s  %s %s  rule=%s  layer=%s  (%s)\n",
			dec.Action, dec.Door, client.CleanLine(dec.Target), client.CleanLine(dec.Rule), dec.Layer, client.CleanLine(dec.Reason))
	case dec.Rule != "":
		fmt.Fprintf(w, "%s  %s %s  rule=%s  layer=%s\n",
			dec.Action, dec.Door, client.CleanLine(dec.Target), client.CleanLine(dec.Rule), dec.Layer)
	default:
		fmt.Fprintf(w, "%s  %s %s  layer=%s  (%s)\n",
			dec.Action, dec.Door, client.CleanLine(dec.Target), dec.Layer, client.CleanLine(dec.Reason))
	}
	if dec.Note != "" {
		fmt.Fprintf(w, "note: %s\n", client.CleanLine(dec.Note))
	}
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

func normalizePolicyRuleTarget(door, rawTarget string, isDeny, allowIDN bool) (string, grant.HostCheckResult, error) {
	switch door {
	case api.DefaultPolicyDoor:
		norm, err := client.CheckGrantTarget(rawTarget, grant.CheckOptions{
			AllowIDN: allowIDN,
			IsDeny:   isDeny,
		})
		if err != nil {
			return "", grant.HostCheckResult{}, err
		}
		hostChk, _ := grant.CheckHost(norm, isDeny, true)
		return norm, hostChk, nil
	case string(api.DoorPush):
		pt, err := client.ParsePushTarget(rawTarget)
		if err != nil {
			return "", grant.HostCheckResult{}, err
		}
		return pt.Canonical, grant.HostCheckResult{}, nil
	default:
		chk, err := grant.CheckDoorTarget(door, rawTarget, isDeny, allowIDN)
		if err != nil {
			return "", grant.HostCheckResult{}, grantErrToUser(err)
		}
		return chk.Canonical, grant.HostCheckResult{}, nil
	}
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
