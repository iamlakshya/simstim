package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/iamlakshya/simstim/internal/schema"
)

func TestRunCheckPassesAndFailsOnBreakingBaseline(t *testing.T) {
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	if err := run([]string{"-update", "-baseline", dir, "-release", "v0.2.0"}, &out, &errOut); err != nil {
		t.Fatalf("update baseline: %v", err)
	}
	if !strings.Contains(out.String(), `baseline "v0.2.0"`) {
		t.Errorf("update output = %q, want baseline label", out.String())
	}

	out.Reset()
	errOut.Reset()
	if err := run([]string{"-baseline", dir}, &out, &errOut); err != nil {
		t.Fatalf("check baseline: %v", err)
	}
	if !strings.Contains(out.String(), "check-schemas: ok") {
		t.Errorf("check output = %q, want ok message", out.String())
	}

	// Inject a property into the stored version baseline that the live schema
	// lacks, simulating a breaking property removal in current code.
	verPath := filepath.Join(dir, "v1", "version.schema.json")
	raw, err := os.ReadFile(verPath)
	if err != nil {
		t.Fatal(err)
	}
	var s jsonschema.Schema
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	s.Properties["legacy_removed"] = &jsonschema.Schema{Type: "string"}
	mutated, err := schema.Marshal(&s)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(verPath, mutated, 0o644); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errOut.Reset()
	err = run([]string{"-baseline", dir}, &out, &errOut)
	if err == nil {
		t.Fatal("check unexpectedly passed after simulating property removal")
	}
	if !strings.Contains(errOut.String(), "version.legacy_removed") || !strings.Contains(errOut.String(), "property_removed") {
		t.Errorf("stderr = %q, want version.legacy_removed [property_removed]", errOut.String())
	}
	if !strings.Contains(err.Error(), "Try:") {
		t.Errorf("error = %q, want Try: hint", err.Error())
	}

	// -update without -allow-breaking refuses to overwrite a breaking diff.
	out.Reset()
	errOut.Reset()
	err = run([]string{"-update", "-baseline", dir, "-release", "v0.3.0"}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("update without -allow-breaking = %v, want refusal with Try: hint", err)
	}

	// -update with -allow-breaking refreshes the baseline cleanly.
	out.Reset()
	errOut.Reset()
	if err := run([]string{"-update", "-allow-breaking", "-baseline", dir, "-release", "v0.3.0"}, &out, &errOut); err != nil {
		t.Fatalf("update with -allow-breaking: %v", err)
	}
	out.Reset()
	errOut.Reset()
	if err := run([]string{"-baseline", dir}, &out, &errOut); err != nil {
		t.Fatalf("check after refresh: %v", err)
	}
}

func TestRunRejectsBadArgsAndMissingBaseline(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run([]string{"--help"}, &out, &errOut); err != nil {
		t.Fatalf("--help err = %v, want nil", err)
	}
	if !strings.Contains(out.String(), "Usage: go run ./cmd/schemacheck") {
		t.Fatalf("--help stdout = %q, want usage", out.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("--help stderr = %q, want empty", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if err := run([]string{"--definitely-unknown"}, &out, &errOut); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("unknown flag err = %v, want error with Try: hint", err)
	}
	if errOut.Len() != 0 {
		t.Fatalf("unknown flag wrote duplicate flag output to stderr: %q", errOut.String())
	}

	if err := run([]string{"extra"}, &out, &errOut); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("extra arg err = %v, want error with Try: hint", err)
	}
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if err := run([]string{"-baseline", missing}, &out, &errOut); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("missing baseline err = %v, want error with Try: hint", err)
	}
}

func TestRunUpdateRefusesMissingReferencedSchemaWithoutAllowBreaking(t *testing.T) {
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	if err := run([]string{"-update", "-baseline", dir, "-release", "v0.2.0"}, &out, &errOut); err != nil {
		t.Fatalf("seed baseline: %v", err)
	}
	// Remove one referenced schema file while leaving manifest.json intact.
	if err := os.Remove(filepath.Join(dir, "v1", "version.schema.json")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	err := run([]string{"-update", "-baseline", dir, "-release", "v2.0.0"}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("update with missing referenced schema = %v, want refusal with Try hint", err)
	}
	raw, rerr := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if rerr != nil || !strings.Contains(string(raw), `"v0.2.0"`) {
		t.Fatalf("manifest.json was overwritten despite refusal: %q (%v)", string(raw), rerr)
	}
}
