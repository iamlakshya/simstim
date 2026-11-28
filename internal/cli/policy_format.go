package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"slices"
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

func checkPolicyFlagConflicts(door string, once, public, hasTools bool) error {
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
			Hint: "Leave out --once for push or --tools grants.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	return nil
}

func checkPolicyRuleTarget(door, rawTarget string, isDeny, idn bool) (string, error) {
	if door == string(api.DoorPush) {
		pt, err := client.ParsePushTarget(rawTarget)
		if err != nil {
			return "", err
		}
		return pt.Canonical, nil
	}
	return client.CheckGrantTarget(rawTarget, grant.CheckOptions{
		AllowIDN: idn,
		IsDeny:   isDeny,
	})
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
	var hdr []string
	if snap.Level != "" {
		hdr = append(hdr, "wall: "+snap.Level)
	}
	if snap.Preset != "" {
		hdr = append(hdr, "preset: "+snap.Preset)
	}
	if snap.Unknown != "" {
		hdr = append(hdr, "unknown: "+snap.Unknown)
	}
	if snap.Profile != "" {
		hdr = append(hdr, "profile: "+snap.Profile)
	}
	if snap.Repo != "" {
		hdr = append(hdr, "repo: "+snap.Repo)
	}
	if len(hdr) > 0 {
		fmt.Fprintln(w, strings.Join(hdr, "  "))
	}
	if snap.AskPaused {
		limit := snap.RefusalLimit
		if limit <= 0 {
			limit = api.HoldRefusalLimit
		}
		fmt.Fprintf(w, "Paused asking after %d refusals in 10m; new unknown hosts are refused.\n", limit)
	}
	if len(snap.Held) > 0 {
		fmt.Fprintln(w, "\nHeld requests:")
		now := time.Now()
		for _, h := range snap.Held {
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
	if len(snap.Rules) == 0 {
		if len(snap.Held) == 0 {
			fmt.Fprintln(w, "No rules.")
		}
		return
	}
	var netRules, pushRules []api.PolicyRule
	for _, r := range snap.Rules {
		if r.Door == string(api.DoorPush) {
			pushRules = append(pushRules, r)
		} else {
			netRules = append(netRules, r)
		}
	}
	if len(netRules) > 0 {
		fmt.Fprintln(w, "\nRules (net):")
		printPolicyRuleRows(w, netRules)
	}
	if len(pushRules) > 0 {
		fmt.Fprintln(w, "\nRules (push):")
		printPolicyRuleRows(w, pushRules)
	}
}

func printPolicyRuleRows(w io.Writer, rules []api.PolicyRule) {
	for _, r := range rules {
		extra := ""
		if r.Once > 0 {
			extra += fmt.Sprintf("  (once:%d)", r.Once)
		}
		if len(r.Tools) > 0 {
			extra += fmt.Sprintf("  (tools:%s)", strings.Join(r.Tools, ","))
		}
		fmt.Fprintf(w, "  %-8s %-6s %-32s %s%s\n", shown(r.ID), shown(r.Action), shown(r.Target), shown(r.Layer), extra)
	}
}

func localPolicySnapshot(ctx context.Context, repo, profile string) (api.PolicySnapshot, error) {
	s := client.LoadSettings()
	if repo == "." {
		origin, err := client.RepoOrigin(ctx, ".")
		if err != nil {
			return api.PolicySnapshot{}, err
		}
		repo = origin
	}
	snap := api.PolicySnapshot{
		Version:      api.PolicySnapshotVersion,
		Revision:     1,
		Preset:       s.Sandbox.Preset,
		Unknown:      s.Network.Unknown,
		Profile:      s.Sandbox.Profile,
		Repo:         repo,
		Hold:         s.Network.Hold,
		AskOpen:      s.Network.AskOpen,
		RefusalLimit: api.HoldRefusalLimit,
	}
	var rules []api.PolicyRule
	rules = appendPolicyRuleList(rules, "all", "", "deny", api.DefaultPolicyDoor, s.Network.Deny)
	rules = appendPolicyRuleList(rules, "all", "", "allow", api.DefaultPolicyDoor, s.Network.Allow)
	rules = appendPolicyRuleList(rules, "all", "", "allow", string(api.DoorPush), s.Network.Push)
	rules = appendModelToolRuleList(rules, "all", "", s.Network.ModelTools)
	if rl, ok := s.Repos[repo]; repo != "" && ok {
		applyLocalPolicyLayer(&snap, rl, true)
		rules = appendPolicyRuleList(rules, "repo", repo, "deny", api.DefaultPolicyDoor, rl.Network.Deny)
		rules = appendPolicyRuleList(rules, "repo", repo, "allow", api.DefaultPolicyDoor, rl.Network.Allow)
		rules = appendPolicyRuleList(rules, "repo", repo, "allow", string(api.DoorPush), rl.Network.Push)
		rules = appendModelToolRuleList(rules, "repo", repo, rl.Network.ModelTools)
	}
	if profile != "" {
		snap.Profile = profile
	}
	if pl, ok := s.Profiles[snap.Profile]; snap.Profile != "" && ok {
		applyLocalPolicyLayer(&snap, pl, false)
		rules = appendPolicyRuleList(rules, "profile", snap.Profile, "deny", api.DefaultPolicyDoor, pl.Network.Deny)
		rules = appendPolicyRuleList(rules, "profile", snap.Profile, "allow", api.DefaultPolicyDoor, pl.Network.Allow)
		rules = appendPolicyRuleList(rules, "profile", snap.Profile, "allow", string(api.DoorPush), pl.Network.Push)
		rules = appendModelToolRuleList(rules, "profile", snap.Profile, pl.Network.ModelTools)
	}
	slices.SortStableFunc(rules, func(a, b api.PolicyRule) int {
		if a.Door != b.Door {
			return strings.Compare(a.Door, b.Door)
		}
		if a.Action != b.Action {
			if a.Action == "deny" {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	snap.Rules = rules
	return snap, nil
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

func appendPolicyRuleList(rules []api.PolicyRule, layerKind, layerName, action, door string, list []string) []api.PolicyRule {
	layer := layerKind
	if layerName != "" {
		layer = layerKind + ":" + layerName
	}
	for _, target := range list {
		rules = append(rules, api.PolicyRule{
			ID:        api.PolicyRuleID(layerKind, layerName, action, door, target, ""),
			Action:    action,
			Door:      door,
			Target:    target,
			Layer:     layer,
			Removable: true,
		})
	}
	return rules
}

func applyLocalPolicyLayer(snap *api.PolicySnapshot, layer client.PolicyLayer, withProfile bool) {
	if layer.Sandbox.Preset != "" {
		snap.Preset = layer.Sandbox.Preset
	}
	if withProfile && layer.Sandbox.Profile != "" {
		snap.Profile = layer.Sandbox.Profile
	}
	if layer.Network.Unknown != "" {
		snap.Unknown = layer.Network.Unknown
	}
	if layer.Network.Hold != "" {
		snap.Hold = layer.Network.Hold
	}
	if layer.Network.AskOpen != "" {
		snap.AskOpen = layer.Network.AskOpen
	}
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
