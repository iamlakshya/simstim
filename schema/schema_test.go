package schema_test

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/schema"
)

var snakeKeyRE = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func TestRegistryGeneratesValidSchemas(t *testing.T) {
	reg := schema.Registry()
	if len(reg) < 20 {
		t.Fatalf("registry has only %d entries", len(reg))
	}
	seen := map[string]bool{}
	for _, entry := range reg {
		if seen[entry.Name] {
			t.Errorf("duplicate schema name %q", entry.Name)
		}
		seen[entry.Name] = true
		if !snakeKeyRE.MatchString(entry.Name) {
			t.Errorf("schema name %q is not snake_case", entry.Name)
		}
		if entry.Version != schema.Version {
			t.Errorf("%s: version = %d, want %d", entry.Name, entry.Version, schema.Version)
		}
		if entry.Tier != schema.TierStable && entry.Tier != schema.TierExperimental {
			t.Errorf("%s: unexpected tier %q", entry.Name, entry.Tier)
		}
		if len(entry.Commands) == 0 || entry.Summary == "" {
			t.Errorf("%s: missing commands or summary", entry.Name)
		}

		s, err := schema.Generate(entry.Name)
		if err != nil {
			t.Fatalf("Generate(%q): %v", entry.Name, err)
		}
		if s.Schema != schema.Draft202012 {
			t.Errorf("%s: $schema = %q, want %q", entry.Name, s.Schema, schema.Draft202012)
		}
		wantID := "https://" + brand.Name + ".dev/schemas/v1/" + entry.Name + ".schema.json"
		if s.ID != wantID {
			t.Errorf("%s: $id = %q, want %q", entry.Name, s.ID, wantID)
		}
		if s.Type != "object" {
			t.Errorf("%s: root type = %q, want object", entry.Name, s.Type)
		}
		vProp, ok := s.Properties["v"]
		if !ok || vProp.Const == nil || *vProp.Const != 1 {
			t.Errorf("%s: missing const 1 on property v: %+v", entry.Name, vProp)
		}
		if _, err := s.Resolve(nil); err != nil {
			t.Errorf("%s: Resolve failed: %v", entry.Name, err)
		}
		checkSchemaNode(t, entry.Name, s)
		raw, err := schema.Marshal(s)
		if err != nil || !json.Valid(raw) {
			t.Errorf("%s: Marshal failed: %v", entry.Name, err)
		}
	}
}

func checkSchemaNode(t *testing.T, path string, s *jsonschema.Schema) {
	t.Helper()
	if s == nil {
		return
	}
	if s.Type == "null" {
		t.Errorf("%s: schema allows null type", path)
	}
	for _, typ := range s.Types {
		if typ == "null" {
			t.Errorf("%s: schema union includes null: %v", path, s.Types)
		}
	}
	if len(s.Properties) > 0 && s.AdditionalProperties != nil && s.AdditionalProperties.Not != nil {
		t.Errorf("%s: struct schema forbids additionalProperties (breaks additive rule)", path)
	}
	for k, prop := range s.Properties {
		if !snakeKeyRE.MatchString(k) {
			t.Errorf("%s: property %q is not snake_case", path, k)
		}
		checkSchemaNode(t, path+"."+k, prop)
	}
	checkSchemaNode(t, path+"[]", s.Items)
	checkSchemaNode(t, path+".*", s.AdditionalProperties)
	for k, def := range s.Defs {
		checkSchemaNode(t, path+"/$defs/"+k, def)
	}
}

func TestSchemaPackageHasLeafImportsOnly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, imp := range parsed.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(p, "/internal/") && !strings.HasSuffix(p, "/internal/brand") {
				t.Errorf("%s imports forbidden internal package %q", file, p)
			}
			for _, bad := range []string{"github.com/spf13/", "charm.land/", "golang.org/x/term"} {
				if strings.HasPrefix(p, bad) {
					t.Errorf("%s imports forbidden UI/CLI package %q", file, p)
				}
			}
		}
	}
}
