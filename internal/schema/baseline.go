package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

const baselineManifestFile = "manifest.json"

// SchemaKey uniquely identifies one schema version in a baseline or registry.
type SchemaKey struct {
	Name    string
	Version int
}

// BaselineManifest indexes a stored release snapshot of public JSON Schemas.
type BaselineManifest struct {
	Baseline string          `json:"baseline"`
	Schemas  []BaselineEntry `json:"schemas"`
}

// BaselineEntry describes one schema file stored in a baseline directory.
type BaselineEntry struct {
	Name     string `json:"name"`
	Version  int    `json:"version"`
	Tier     Tier   `json:"tier"`
	TopLevel string `json:"top_level"`
	File     string `json:"file"`
}

// Baseline holds a loaded or in-memory snapshot of schemas keyed by name and version.
type Baseline struct {
	Manifest BaselineManifest
	Schemas  map[SchemaKey]*jsonschema.Schema
}

// BaselineID returns the brand-neutral Draft 2020-12 "$id" URI written into
// stored baseline schema files so product renames do not invalidate snapshots.
func BaselineID(name string, version int) string {
	return fmt.Sprintf("urn:schema:v%d:%s", version, name)
}

// CurrentSnapshot builds an in-memory Baseline from the live Registry.
func CurrentSnapshot(label string) (*Baseline, error) {
	reg := Registry()
	b := &Baseline{
		Manifest: BaselineManifest{
			Baseline: label,
			Schemas:  make([]BaselineEntry, 0, len(reg)),
		},
		Schemas: make(map[SchemaKey]*jsonschema.Schema, len(reg)),
	}
	for _, e := range reg {
		s, err := Generate(e.Name)
		if err != nil {
			return nil, fmt.Errorf("generate %q for snapshot: %w", e.Name, err)
		}
		s.ID = BaselineID(e.Name, e.Version)
		rel := filepath.ToSlash(filepath.Join(fmt.Sprintf("v%d", e.Version), e.Name+".schema.json"))
		b.Manifest.Schemas = append(b.Manifest.Schemas, BaselineEntry{
			Name:     e.Name,
			Version:  e.Version,
			Tier:     e.Tier,
			TopLevel: e.TopLevel,
			File:     rel,
		})
		b.Schemas[SchemaKey{Name: e.Name, Version: e.Version}] = s
	}
	return b, nil
}

// LoadBaseline reads a stored baseline manifest and all referenced JSON Schema
// documents from dir.
func LoadBaseline(dir string) (*Baseline, error) {
	rawManifest, err := os.ReadFile(filepath.Join(dir, baselineManifestFile))
	if err != nil {
		return nil, fmt.Errorf("read schema baseline manifest %s: %w", dir, err)
	}
	var m BaselineManifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		return nil, fmt.Errorf("decode schema baseline manifest: %w", err)
	}
	if len(m.Schemas) == 0 {
		return nil, errors.New("schema baseline manifest lists no schemas")
	}
	b := &Baseline{
		Manifest: m,
		Schemas:  make(map[SchemaKey]*jsonschema.Schema, len(m.Schemas)),
	}
	for _, e := range m.Schemas {
		key := SchemaKey{Name: e.Name, Version: e.Version}
		if _, dup := b.Schemas[key]; dup {
			return nil, fmt.Errorf("duplicate baseline entry %s v%d", e.Name, e.Version)
		}
		s, err := loadBaselineSchema(dir, e)
		if err != nil {
			return nil, err
		}
		b.Schemas[key] = s
	}
	return b, nil
}

func loadBaselineSchema(dir string, e BaselineEntry) (*jsonschema.Schema, error) {
	clean := filepath.Clean(filepath.FromSlash(e.File))
	if e.File == "" || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("baseline entry %s v%d has invalid file path %q", e.Name, e.Version, e.File)
	}
	raw, err := os.ReadFile(filepath.Join(dir, clean))
	if err != nil {
		return nil, fmt.Errorf("read baseline schema %s: %w", e.File, err)
	}
	var s jsonschema.Schema
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("decode baseline schema %s: %w", e.File, err)
	}
	if _, err := s.Resolve(nil); err != nil {
		return nil, fmt.Errorf("resolve baseline schema %s: %w", e.File, err)
	}
	return &s, nil
}

// WriteBaseline writes the current Registry snapshot into dir, removing stale
// schema files left from earlier snapshots.
func WriteBaseline(dir, release string) error {
	if strings.TrimSpace(release) == "" {
		release = "unreleased"
	}
	snap, err := CurrentSnapshot(release)
	if err != nil {
		return err
	}
	keep := make(map[string]bool, len(snap.Manifest.Schemas))
	for _, e := range snap.Manifest.Schemas {
		rel := filepath.FromSlash(e.File)
		keep[rel] = true
		raw, err := Marshal(snap.Schemas[SchemaKey{Name: e.Name, Version: e.Version}])
		if err != nil {
			return fmt.Errorf("marshal baseline schema %s: %w", e.Name, err)
		}
		if err := writeIfChanged(filepath.Join(dir, rel), raw); err != nil {
			return err
		}
	}
	manifestBytes, err := json.MarshalIndent(snap.Manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("encode baseline manifest: %w", err)
	}
	if err := writeIfChanged(filepath.Join(dir, baselineManifestFile), append(manifestBytes, '\n')); err != nil {
		return err
	}
	return pruneStaleBaselineFiles(dir, keep)
}

func writeIfChanged(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: committed public JSON schema snapshot directory
		return fmt.Errorf("create baseline directory for %s: %w", path, err)
	}
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) {
		return nil
	}
	if err := os.WriteFile(path, data, 0o644); err != nil { //nolint:gosec // G306: committed public JSON schema snapshot file
		return fmt.Errorf("write baseline file %s: %w", path, err)
	}
	return nil
}

func pruneStaleBaselineFiles(dir string, keep map[string]bool) error {
	matches, err := filepath.Glob(filepath.Join(dir, "v*", "*.schema.json"))
	if err != nil {
		return fmt.Errorf("scan stale baseline files: %w", err)
	}
	slices.Sort(matches)
	for _, match := range matches {
		rel, err := filepath.Rel(dir, match)
		if err != nil {
			return fmt.Errorf("relative baseline path %s: %w", match, err)
		}
		if !keep[rel] {
			if err := os.Remove(match); err != nil {
				return fmt.Errorf("remove stale baseline file %s: %w", match, err)
			}
		}
	}
	return nil
}

// CheckDir loads the baseline stored in baselineDir and compares it against
// the live Registry.
func CheckDir(baselineDir string) (BaselineManifest, []BreakingChange, error) {
	base, err := LoadBaseline(baselineDir)
	if err != nil {
		return BaselineManifest{}, nil, err
	}
	cur, err := CurrentSnapshot("current")
	if err != nil {
		return BaselineManifest{}, nil, err
	}
	return base.Manifest, CheckCompatibility(base, cur), nil
}
