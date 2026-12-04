package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/bundle"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/version"
)

const (
	doctorFormatText     = "text"
	doctorFormatMarkdown = "markdown"
)

func validateDoctorFormat(format string, asJSON, fix bool, hostName string) error {
	switch format {
	case "", doctorFormatText, doctorFormatMarkdown:
	default:
		return &client.UserError{
			Msg:  fmt.Sprintf("--format %q is not supported", format),
			Hint: "Pass --format text or --format markdown.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	if format == doctorFormatMarkdown && asJSON {
		return &client.UserError{
			Msg:  "--format markdown and --json cannot go together",
			Hint: "Use either --format markdown or --json.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if format == doctorFormatMarkdown && fix {
		return &client.UserError{
			Msg:  "--format markdown and --fix cannot go together",
			Hint: "Run " + brand.Name + " doctor --fix first, then " + brand.Name + " doctor --format markdown.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if hostName != "" && format != doctorFormatMarkdown {
		q := "<host>"
		if client.ValidHostName(hostName) {
			q = client.ShellQuote(hostName)
		}
		hint := "Run " + brand.Name + " doctor --format markdown --host " + q + ", or " + brand.Name + " host doctor " + q + "."
		if !whole(hint) {
			hint = "Run " + brand.Name + " doctor --format markdown --host <host>, or " + brand.Name + " host doctor <host>."
		}
		return &client.UserError{
			Msg:  "--host on doctor is for --format markdown",
			Hint: hint,
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	return nil
}

type doctorMarkdownData struct {
	Version      string
	Protocol     string
	Helper       string
	ClientOS     string
	ClientArch   string
	Checks       []api.Check
	Fixes        []api.Fix
	Host         *client.Host
	HostInfo     *client.HostInfo
	HostFixes    []api.Fix
	HostFixesErr string
	HostErr      string
}

func runDoctorMarkdown(cmd *cobra.Command, hostName string) error {
	st := storeOf(cmd)
	ctx := context.Background()
	if cmd != nil && cmd.Context() != nil {
		ctx = cmd.Context()
	}
	data := doctorMarkdownData{
		Version:    version.Version,
		Protocol:   version.Protocol,
		Helper:     st.HelperVersionContext(ctx),
		ClientOS:   runtime.GOOS,
		ClientArch: runtime.GOARCH,
		Checks:     st.LocalChecks(),
		Fixes:      st.LocalFixes(false, nil),
	}
	if hostName != "" {
		h, err := st.FindHost(hostName)
		if err != nil {
			return err
		}
		data.Host = &h
		if err := gatherHostDoctorForMarkdown(cmd, h, &data); err != nil {
			return err
		}
	}
	raw := renderDoctorMarkdown(data)
	redacted, counts, notes := bundle.RedactText(cmd.Context(), raw, bundle.HostValues(data.Host, data.HostInfo))
	if _, err := io.WriteString(ioOf(cmd).Out, redacted); err != nil {
		return fmt.Errorf("write diagnostics: %w", err)
	}
	printMarkdownRedactionSummary(cmd, counts, notes, data.HostErr != "")
	return nil
}

func gatherHostDoctorForMarkdown(cmd *cobra.Command, h client.Host, data *doctorMarkdownData) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
	defer cancel()
	info, conn, _, err := collectHostDoctor(ctx, h)
	if err != nil {
		if stopped(cmd.Context()) || errors.Is(err, context.Canceled) {
			return err
		}
		data.HostErr = describe(err, cmd).msg
		return nil
	}
	defer conn.Close()
	data.HostInfo = &info
	if conn.HasFeature("doctor.fix") {
		fctx, fcancel := context.WithTimeout(ctx, 10*time.Second)
		fixes, ferr := conn.HostFixes(fctx, false, nil)
		fcancel()
		if ferr != nil {
			if stopped(cmd.Context()) || errors.Is(ferr, context.Canceled) {
				return ferr
			}
			data.HostFixesErr = describe(ferr, cmd).msg
		} else {
			applyHostFixTarget(fixes, h.SSH)
			data.HostFixes = fixes
		}
	}
	return nil
}

func renderDoctorMarkdown(d doctorMarkdownData) string {
	var b strings.Builder
	b.WriteString("### Diagnostics\n\n")
	fmt.Fprintf(&b, "- **Version:** `%s %s (protocol %s, host helper %s)`\n", brand.Name, d.Version, d.Protocol, d.Helper)
	fmt.Fprintf(&b, "- **Client:** `%s/%s`\n\n", d.ClientOS, d.ClientArch)
	b.WriteString("#### Local doctor\n\n")
	writeMarkdownChecks(&b, d.Checks)
	writeMarkdownFixes(&b, "Pending local fixes", d.Fixes)
	if d.Host != nil {
		writeMarkdownHostSection(&b, *d.Host, d.HostInfo, d.HostFixes, d.HostFixesErr, d.HostErr)
	}
	return b.String()
}

func writeMarkdownHostSection(b *strings.Builder, h client.Host, info *client.HostInfo, fixes []api.Fix, hostFixesErr, hostErr string) {
	fmt.Fprintf(b, "\n#### Host doctor (`%s`)\n\n", client.CleanLine(h.Name))
	if hostErr != "" {
		fmt.Fprintf(b, "- **Error:** %s\n", client.CleanLine(hostErr))
		return
	}
	if info == nil {
		return
	}
	clean := client.CleanHostInfo(*info)
	writeMarkdownHostMeta(b, h, clean)
	if len(clean.Checks) > 0 {
		b.WriteString("\nChecks:\n")
		writeMarkdownChecks(b, clean.Checks)
	}
	writeMarkdownWalls(b, clean)
	writeMarkdownKernelBugs(b, clean.KernelBugs)
	writeMarkdownAgents(b, clean.AgentChecks)
	if hostFixesErr != "" {
		fmt.Fprintf(b, "\nPending host fixes: unavailable (%s)\n", client.CleanLine(hostFixesErr))
	} else {
		writeMarkdownFixes(b, "Pending host fixes", fixes)
	}
}

func writeMarkdownHostMeta(b *strings.Builder, h client.Host, clean client.HostInfo) {
	sys := clean.Distro
	if sys == "" {
		sys = clean.OS
	}
	kernel := ""
	if clean.Kernel != "" {
		kernel = fmt.Sprintf(", kernel `%s`", clean.Kernel)
	}
	fmt.Fprintf(b, "- **System:** %s (`%s/%s`%s), %d CPUs, %.1f GiB RAM, %.1f GiB free disk\n",
		sys, clean.OS, clean.Arch, kernel, clean.CPUs,
		float64(clean.MemTotal)/(1<<30), float64(clean.DiskFree)/(1<<30))
	fmt.Fprintf(b, "- **Helper:** `%s`\n", clean.Version)
	if clean.Route != "" {
		fmt.Fprintf(b, "- **Route:** %s\n", clean.Route)
	}
	if h.WallFloor != "" {
		fmt.Fprintf(b, "- **Wall floor:** `%s`\n", client.CleanLine(h.WallFloor))
	}
}

func writeMarkdownChecks(b *strings.Builder, checks []api.Check) {
	for _, c := range client.CleanChecks(checks) {
		box := "[ ]"
		if c.OK {
			box = "[x]"
		}
		id := api.DefaultCheckID(c)
		if c.Detail != "" {
			fmt.Fprintf(b, "- %s `%s` — %s\n", box, id, c.Detail)
		} else {
			fmt.Fprintf(b, "- %s `%s`\n", box, id)
		}
		if !c.OK && c.Fix != "" {
			fmt.Fprintf(b, "  - Fix: %s\n", c.Fix)
		}
	}
}

func writeMarkdownFixes(b *strings.Builder, heading string, fixes []api.Fix) {
	if len(fixes) == 0 {
		return
	}
	fmt.Fprintf(b, "\n%s:\n", heading)
	for _, f := range fixes {
		f = cleanFix(f)
		fmt.Fprintf(b, "- `%s` — %s\n", client.CleanLine(f.ID), f.Problem)
	}
}

func writeMarkdownWalls(b *strings.Builder, clean client.HostInfo) {
	walls := clean.Walls
	if len(walls) == 0 && clean.Sandbox != nil {
		walls = clean.Sandbox.Walls
	}
	if len(walls) == 0 {
		return
	}
	b.WriteString("\nSandboxes:\n")
	for _, w := range walls {
		box := "[ ]"
		status := w.Reason
		if w.OK {
			box = "[x]"
			status = "available"
			if w.Version != "" {
				status += " (" + w.Version + ")"
			}
		} else if status == "" {
			status = "unavailable"
		}
		fmt.Fprintf(b, "- %s `%s` (%s): %s\n", box, w.Level, w.Driver, status)
	}
}

func writeMarkdownKernelBugs(b *strings.Builder, bugs []api.KernelBugResult) {
	var notable []api.KernelBugResult
	for _, kb := range bugs {
		if kb.Status != "" && kb.Status != api.KernelBugFixed {
			notable = append(notable, kb)
		}
	}
	if len(notable) == 0 {
		return
	}
	b.WriteString("\nKernel advisories:\n")
	for _, kb := range notable {
		fmt.Fprintf(b, "- `%s` (%s): %s\n", kb.ID, kb.Status, kb.Detail)
	}
}

func writeMarkdownAgents(b *strings.Builder, checks []api.AgentCheck) {
	if len(checks) == 0 {
		return
	}
	b.WriteString("\nAgents:\n")
	for _, a := range checks {
		state := "not installed"
		if a.Installed {
			state = "installed"
			if a.Login != "" {
				state += ", login " + a.Login
			}
		}
		fmt.Fprintf(b, "- `%s` (%s): %s\n", a.Kind, a.Title, state)
	}
}

func printMarkdownRedactionSummary(cmd *cobra.Command, counts []bundle.Count, notes []string, hostFailed bool) {
	if hostFailed {
		say(cmd, "The host did not answer; the redacted error was included in the Markdown block.\n")
	}
	if len(counts) > 0 {
		parts := make([]string, len(counts))
		for i, c := range counts {
			parts[i] = c.String()
		}
		say(cmd, "Redacted %s. Nothing was uploaded — review and paste into your bug report.\n", strings.Join(parts, ", "))
	} else {
		say(cmd, "Nothing was uploaded — review and paste into your bug report.\n")
	}
	for _, n := range notes {
		say(cmd, "Note: %s\n", n)
	}
}
