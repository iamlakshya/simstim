package schema_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestCommittedBaselineCompatible(t *testing.T) {
	manifest, findings, err := schema.CheckDir("baseline")
	if err != nil {
		t.Fatalf("CheckDir(baseline): %v", err)
	}
	if manifest.Baseline == "" {
		t.Error("baseline manifest is missing baseline label")
	}
	if len(findings) > 0 {
		lines := make([]string, len(findings))
		for i, f := range findings {
			lines[i] = f.String()
		}
		t.Fatalf("breaking schema changes against baseline %q:\n%s", manifest.Baseline, strings.Join(lines, "\n"))
	}
	// Baseline snapshots stay brand-neutral so product renames do not break them.
	err = filepath.WalkDir("baseline", func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if strings.Contains(strings.ToLower(string(raw)), strings.ToLower(brand.Name)) {
			t.Errorf("baseline file %s spells product name %q", path, brand.Name)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk baseline: %v", err)
	}
}

func TestWriteAndLoadBaselineRoundTrip(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, "v1", "stale_removed.schema.json")
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := schema.WriteBaseline(dir, "v0.2.0"); err != nil {
		t.Fatalf("WriteBaseline: %v", err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale schema file %s was not pruned", stale)
	}
	manifest, findings, err := schema.CheckDir(dir)
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}
	if manifest.Baseline != "v0.2.0" {
		t.Errorf("baseline = %q, want v0.2.0", manifest.Baseline)
	}
	if len(findings) != 0 {
		t.Fatalf("unexpected breaking findings on fresh baseline: %v", findings)
	}
	if len(manifest.Schemas) != len(schema.Registry()) {
		t.Errorf("manifest has %d schemas, want %d", len(manifest.Schemas), len(schema.Registry()))
	}

	// Reject traversal paths in manifest.json.
	badDir := t.TempDir()
	badManifest := `{"baseline":"v0.2.0","schemas":[{"name":"session","version":1,"tier":"stable","top_level":"object","file":"../escape.json"}]}`
	if err := os.WriteFile(filepath.Join(badDir, "manifest.json"), []byte(badManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := schema.LoadBaseline(badDir); err == nil {
		t.Error("LoadBaseline accepted path traversal in manifest file")
	}
}

func makeTestBaseline(entries []schema.BaselineEntry, schemas map[schema.SchemaKey]*jsonschema.Schema) *schema.Baseline {
	return &schema.Baseline{
		Manifest: schema.BaselineManifest{Baseline: "v1.0.0", Schemas: entries},
		Schemas:  schemas,
	}
}
