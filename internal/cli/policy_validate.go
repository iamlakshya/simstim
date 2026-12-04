package cli

import (
	"fmt"
	"strings"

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
			token = resolveForgeToken(cmd.Context(), storeOf(cmd).LoadSettings(), pt.Host, secretTerminal(cmd))
		}
	}
	_, err := checkPushGrant(cmd.Context(), normRepo, client.PushCheckOptions{
		Public:    public,
		ScopeHint: chosen.flagHint(),
		Token:     token,
	})
	return err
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
