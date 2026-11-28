package cli

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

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
	fmt.Fprintln(w, "\nRules (net):")
	for _, r := range snap.Rules {
		extra := ""
		if r.Once > 0 {
			extra = fmt.Sprintf("  (once:%d)", r.Once)
		}
		fmt.Fprintf(w, "  %-8s %-6s %-32s %s%s\n", shown(r.ID), shown(r.Action), shown(r.Target), shown(r.Layer), extra)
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
