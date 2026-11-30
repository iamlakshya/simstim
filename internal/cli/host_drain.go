package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

const maxDrainReasonLen = 200

func parseDrainHostSetting(hostName, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", &client.UserError{
			Msg:  "drain needs a reason, or off to clear it",
			Hint: brand.Name + " host set " + client.ShellQuote(hostName) + " drain=reboot",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	if strings.EqualFold(trimmed, "off") {
		return "off", nil
	}
	if strings.EqualFold(trimmed, "purge") {
		return "", &client.UserError{
			Msg:  `drain reason "purge" is reserved for host purge`,
			Hint: brand.Name + " host set " + client.ShellQuote(hostName) + " drain=maintenance",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", &client.UserError{
				Msg:  "drain reason cannot hold control characters",
				Hint: brand.Name + " host set " + client.ShellQuote(hostName) + " drain=reboot",
				Code: "bad_value",
				Kind: client.KindUsage,
			}
		}
	}
	if utf8.RuneCountInString(trimmed) > maxDrainReasonLen {
		return "", &client.UserError{
			Msg:  fmt.Sprintf("drain reason is too long (at most %d characters)", maxDrainReasonLen),
			Hint: brand.Name + " host set " + client.ShellQuote(hostName) + " drain=reboot",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	return trimmed, nil
}

func hasLocalHostSettings(items []hostSetting) bool {
	for _, s := range items {
		if s.key != "drain" {
			return true
		}
	}
	return false
}

func applyRemoteDrain(ctx context.Context, h client.Host, parsed parsedHostSettings, interactive bool) (*api.DrainResult, error) {
	if parsed.wantDrain == nil {
		return nil, nil
	}
	val := *parsed.wantDrain
	on := !strings.EqualFold(val, "off")
	reason := ""
	if on {
		reason = val
	}
	dctx, cancel := context.WithTimeout(client.WithoutInstall(ctx), 30*time.Second)
	defer cancel()
	conn, err := client.Dial(dctx, h, interactive)
	if err != nil {
		return nil, wrapDrainApplyError(h.Name, val, parsed.items, err)
	}
	defer conn.Close()
	res, err := conn.Drain(dctx, on, reason)
	if err != nil {
		return nil, wrapDrainApplyError(h.Name, val, parsed.items, err)
	}
	client.UpdateCachedHostDrain(h.Name, res)
	return &res, nil
}

func wrapDrainApplyError(hostName, drainVal string, items []hostSetting, err error) error {
	var applied []string
	for _, s := range items {
		if s.key == "drain" {
			continue
		}
		applied = append(applied, s.key+"="+s.val)
	}
	if len(applied) == 0 {
		return err
	}
	r := describe(err, nil)
	return &client.UserError{
		Msg:  fmt.Sprintf("could not set drain=%s on %s (%s); already saved: %s", drainVal, hostName, r.msg, strings.Join(applied, ", ")),
		Hint: brand.Name + " host set " + client.ShellQuote(hostName) + " drain=" + client.ShellQuote(drainVal),
		Code: "apply_drain_failed",
	}
}

func printHostHealthSection(rows, hints io.Writer, hostName string, items []api.Health) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(rows, "\nHealth on %s:\n", hostName)
	for _, h := range items {
		mark := "✓"
		switch h.Severity {
		case api.HealthBlocksNew:
			mark = "✕"
		case api.HealthWarn:
			mark = "!"
		}
		fmt.Fprintf(rows, "  %s %-16s %s\n", mark, shown(h.ID), shown(h.Text))
		if h.Try != "" && h.Severity != api.HealthOK {
			fmt.Fprintf(hints, "    Try: %s\n", shown(h.Try))
		}
	}
}

// upgradeRuntimeOnStart installs missing small runtime files on use before
// starting a microvm or gvisor sandbox (isolation spec 14.11.2). On own and
// throwaway hosts it proceeds with one progress line; on shared hosts it asks
// at a terminal and fails with needs_answer when input is off.
func upgradeRuntimeOnStart(cmd *cobra.Command, p *prompter, conn *client.Conn, h client.Host, a client.NewArgs) error {
	if a.In != "" || conn == nil || !conn.HasFeature("runtime") {
		return nil
	}
	wallLevel := strings.ToLower(strings.TrimSpace(a.Wall))
	if wallLevel != api.LevelMicroVM && wallLevel != api.LevelGVisor {
		return nil
	}
	manifest := runtimeManifestFunc()
	if len(manifest.Items) == 0 {
		return nil
	}
	var confirm func([]api.RuntimeAsset) (bool, error)
	if p != nil && p.on {
		confirm = func(missing []api.RuntimeAsset) (bool, error) {
			suffix := "s"
			if len(missing) == 1 {
				suffix = ""
			}
			ok, err := p.yesNo(fmt.Sprintf("Install %d updated runtime file%s on shared host %s?", len(missing), suffix, h.Name), false)
			if err != nil {
				return false, err
			}
			if stopped(p.ctx) {
				return false, errInterrupted
			}
			return ok, nil
		}
	}
	out := io.Writer(os.Stderr)
	quiet := jsonOn(cmd)
	if quiet {
		out = io.Discard
	}
	uctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
	defer cancel()
	_, err := client.UpgradeRuntimeOnUse(uctx, conn, client.UpgradeRuntimeOptions{
		Host:      h,
		WallLevel: wallLevel,
		Manifest:  manifest,
		Out:       out,
		Quiet:     quiet,
		Confirm:   confirm,
		EnsureOptions: client.EnsureRuntimeOptions{
			Interactive: p != nil && p.on,
		},
	})
	return err
}
