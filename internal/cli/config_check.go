package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// configCheckCmd checks config.toml and hosts.toml with go-toml/v2 strict
// decoding and value rules (docs/contributing/cli-spec.md 13).
func configCheckCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check the configuration files for mistakes",
		Long: "Checks config.toml and hosts.toml for syntax errors, unknown keys, wrong types and invalid values.\n" +
			"Each problem is printed with its file, line and column, and unknown keys suggest the nearest known key.",
		Example: "  " + brand.Name + " config check\n" +
			"  " + brand.Name + " config check --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rep := runConfigCheck(cmd)
			if asJSON {
				if err := printJSONCmd(cmd, mapConfigReport(rep)); err != nil {
					return err
				}
				if !rep.OK {
					return silentError{code: 1}
				}
				return nil
			}
			if err := printConfigCheck(cmd, rep); err != nil {
				return err
			}
			if !rep.OK {
				return silentError{code: 1}
			}
			return nil
		},
	}
	addJSON(cmd, &asJSON)
	return cmd
}

type configReport = engine.ConfigReport
type checkedFile = engine.CheckedFile
type configFinding = engine.ConfigFinding

// runConfigCheck checks config.toml and hosts.toml through the shared engine
// and builds the structured report.
func runConfigCheck(cmd *cobra.Command) configReport {
	return appFrom(cmd).engine.CheckConfig(cmd.Context(), engine.CheckConfigRequest{
		WorkDir:        ".",
		OldKeymapNames: oldKeymapForms(),
	})
}

func oldKeymapForms() map[string]string {
	out := map[string]string{}
	for _, o := range oldForms {
		if o.Kind == "keymap name" {
			out[o.Old] = o.New
		}
	}
	return out
}

func printConfigCheck(cmd *cobra.Command, rep configReport) error {
	byFile := map[string][]configFinding{}
	var errCount, warnCount int
	var errFiles []string
	seenErrFile := map[string]bool{}
	for _, f := range rep.Findings {
		byFile[f.Path] = append(byFile[f.Path], f)
		if f.Severity == "warning" {
			warnCount++
		} else {
			errCount++
			if !seenErrFile[f.Path] {
				seenErrFile[f.Path] = true
				errFiles = append(errFiles, f.Path)
			}
		}
	}

	for _, cf := range rep.Files {
		if err := printConfigCheckFile(cmd, cf, byFile[cf.Path]); err != nil {
			return err
		}
	}

	if errCount == 0 && len(rep.Layers) > 0 {
		if err := outPrintf(cmd, "Layers for this folder: %s\n", strings.Join(rep.Layers, " -> ")); err != nil {
			return err
		}
	}
	if errCount > 0 || warnCount > 0 {
		if err := outPrintf(cmd, "%s\n", configSummary(errCount, warnCount, len(rep.Files))); err != nil {
			return err
		}
	}
	if errCount > 0 {
		say(cmd, "\nTry: %s\n", configCheckTryHint(rep.Findings, errFiles))
	}
	return nil
}

func printConfigCheckFile(cmd *cobra.Command, cf engine.CheckedFile, fs []configFinding) error {
	if !cf.Exists {
		return outPrintf(cmd, "%s: none yet\n", cf.Path)
	}
	if len(fs) == 0 {
		return outPrintf(cmd, "%s: no problems\n", cf.Path)
	}
	engine.SortConfigFindings(fs)
	for _, f := range fs {
		if err := outPrintf(cmd, "%s\n", formatFinding(f)); err != nil {
			return err
		}
	}
	return nil
}

func formatFinding(f configFinding) string {
	loc := f.Path
	switch {
	case f.Line > 0 && f.Column > 0:
		loc = fmt.Sprintf("%s:%d:%d", f.Path, f.Line, f.Column)
	case f.Line > 0:
		loc = fmt.Sprintf("%s:%d", f.Path, f.Line)
	}
	prefix := ""
	if f.Severity == "warning" {
		prefix = "warning: "
	}
	msg := client.CleanLine(f.Message)
	return fmt.Sprintf("%s: %s%s%s", loc, prefix, msg, formatSuggestions(f.Suggestions))
}

func formatSuggestions(sugg []string) string {
	switch len(sugg) {
	case 0:
		return ""
	case 1:
		return fmt.Sprintf(". Did you mean %q?", client.CleanLine(sugg[0]))
	default:
		q := make([]string, len(sugg))
		for i, s := range sugg {
			q[i] = fmt.Sprintf("%q", client.CleanLine(s))
		}
		return ". Did you mean one of these: " + strings.Join(q, ", ") + "?"
	}
}

func configSummary(errs, warns, files int) string {
	var parts []string
	if errs > 0 {
		parts = append(parts, fmt.Sprintf("%d %s", errs, plural(errs, "error", "errors")))
	}
	if warns > 0 {
		parts = append(parts, fmt.Sprintf("%d %s", warns, plural(warns, "warning", "warnings")))
	}
	return fmt.Sprintf("%s in %d %s.", strings.Join(parts, " and "), files, plural(files, "file", "files"))
}

func configCheckTryHint(findings []configFinding, errFiles []string) string {
	var errs []configFinding
	for _, f := range findings {
		if f.Severity != "warning" {
			errs = append(errs, f)
		}
	}
	if len(errs) == 1 {
		switch errs[0].Code {
		case "host_unknown":
			return fmt.Sprintf("Run %s host ls, then fix the rule and run %s config check.", brand.Name, brand.Name)
		case "host_rule_layer":
			return fmt.Sprintf("Run %s host default <host>, or move the rule to a profile or a repository section.", brand.Name)
		}
	}
	if len(errFiles) == 1 {
		if len(errs) == 1 && errs[0].Code == "unknown_key" && len(errs[0].Suggestions) == 1 {
			return fmt.Sprintf("Fix line %d of %s (try %q) and run %s config check.", errs[0].Line, errFiles[0], errs[0].Suggestions[0], brand.Name)
		}
		return fmt.Sprintf("Fix the errors in %s and run %s config check.", errFiles[0], brand.Name)
	}
	return fmt.Sprintf("Fix the errors above and run %s config check.", brand.Name)
}
