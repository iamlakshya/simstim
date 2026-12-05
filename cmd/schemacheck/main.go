// Command schemacheck verifies that every stable JSON Schema in internal/schema
// stays backwards-compatible with the committed release baseline, and updates
// that baseline when preparing a new release (decisions 0066 and 0068).
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/schema"
)

const defaultBaselineDir = "internal/schema/baseline"

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("schemacheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	baselineDir := fs.String("baseline", defaultBaselineDir, "directory holding the release schema baseline")
	update := fs.Bool("update", false, "write the current registry schemas into the baseline directory")
	release := fs.String("release", "unreleased", "release label recorded in manifest.json when using -update")
	allowBreaking := fs.Bool("allow-breaking", false, "allow -update to overwrite a baseline despite breaking changes")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(stdout, "Usage: go run ./cmd/schemacheck [flags]\n\nFlags:\n")
			fs.SetOutput(stdout)
			fs.PrintDefaults()
			return nil
		}
		return fmt.Errorf("parse flags: %w\n\nTry: go run ./cmd/schemacheck --help", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments %v\nTry: go run ./cmd/schemacheck -baseline %s", fs.Args(), defaultBaselineDir)
	}
	if *update {
		return runUpdate(*baselineDir, *release, *allowBreaking, stdout, stderr)
	}
	return runCheck(*baselineDir, stdout, stderr)
}

func runCheck(dir string, stdout, stderr io.Writer) error {
	manifest, findings, err := schema.CheckDir(dir)
	if err != nil {
		return fmt.Errorf("check schema baseline %s: %w\nTry: check that %s/manifest.json exists, or create it with go run ./cmd/schemacheck -update", dir, err, dir)
	}
	if len(findings) > 0 {
		for _, f := range findings {
			fmt.Fprintln(stderr, f.String())
		}
		return fmt.Errorf("found %d breaking schema change(s) against baseline %q\nTry: keep v1 changes additive, or serve a new schema version alongside v1 (see docs/contributing/decisions/0068-api-stability-tiers.md)", len(findings), manifest.Baseline)
	}
	stable := countStable(manifest.Schemas)
	fmt.Fprintf(stdout, "check-schemas: ok (%d stable schemas compatible with baseline %q)\n", stable, manifest.Baseline)
	return nil
}

func runUpdate(dir, release string, allowBreaking bool, stdout, stderr io.Writer) error {
	if !allowBreaking {
		manifestPath := filepath.Join(dir, "manifest.json")
		if _, statErr := os.Stat(manifestPath); statErr == nil {
			manifest, findings, err := schema.CheckDir(dir)
			if err != nil {
				return fmt.Errorf("check existing baseline %s: %w\nTry: restore the missing or broken baseline schema files, or pass -allow-breaking", dir, err)
			}
			if len(findings) > 0 {
				for _, f := range findings {
					fmt.Fprintln(stderr, f.String())
				}
				return fmt.Errorf("refused to overwrite baseline %q with %d breaking schema change(s)\nTry: keep v1 changes additive, or pass -allow-breaking only after a deprecation window ends", manifest.Baseline, len(findings))
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("check existing baseline manifest %s: %w\nTry: check directory permissions for %s", manifestPath, statErr, dir)
		}
	}
	if err := schema.WriteBaseline(dir, release); err != nil {
		return fmt.Errorf("write schema baseline %s: %w\nTry: check directory permissions for %s", dir, err, dir)
	}
	fmt.Fprintf(stdout, "check-schemas: updated %s (%d schemas, baseline %q)\n", dir, len(schema.Registry()), release)
	return nil
}

func countStable(entries []schema.BaselineEntry) int {
	n := 0
	for _, e := range entries {
		if e.Tier == schema.TierStable {
			n++
		}
	}
	return n
}
