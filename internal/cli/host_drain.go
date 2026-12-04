package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func parseDrainHostSetting(hostName, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "off") {
		return "off", nil
	}
	clean, issue := api.ValidateDrainReason(raw)
	if issue != nil {
		return "", &client.UserError{
			Msg:  issue.Message,
			Hint: brand.Name + " host set " + client.ShellQuote(hostName) + " drain=" + issue.ExampleValue,
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	return clean, nil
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
	client.StoreFromContext(ctx).UpdateCachedHostDrain(h.Name, res)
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
	if isCancel(err) || errors.Is(err, context.Canceled) || r.kind == client.KindCancelled {
		return err
	}
	msg := fmt.Sprintf("could not set drain=%s on %s (%s); already saved: %s", drainVal, hostName, r.msg, strings.Join(applied, ", "))
	if r.kind == client.KindRefused || r.kind == client.KindNeedsAnswer {
		hint := r.try
		if hint == "" {
			hint = brand.Name + " host set " + client.ShellQuote(hostName) + " drain=" + client.ShellQuote(drainVal)
		}
		return &client.UserError{
			Msg:  msg,
			Hint: hint,
			Code: r.code,
			Kind: r.kind,
		}
	}
	return &client.UserError{
		Msg:  msg,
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
