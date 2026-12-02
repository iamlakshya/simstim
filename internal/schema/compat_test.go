package schema_test

import (
	"os"
	"path/filepath"
	"slices"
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

func TestCheckCompatibilityDetectsBreakingChanges(t *testing.T) {
	v1 := any(float64(1))
	v2 := any(float64(2))
	min1 := 1.0
	min5 := 5.0
	max10 := 10.0
	max5 := 5.0
	minLen2 := 2
	maxLen8 := 8

	baseObj := func() *jsonschema.Schema {
		return &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"v":      {Type: "integer", Const: &v1},
				"id":     {Type: "string"},
				"note":   {Type: "string"},
				"count":  {Type: "integer", Minimum: &min1, Maximum: &max10},
				"tags":   {Type: "array", Items: &jsonschema.Schema{Type: "string"}},
				"labels": {Type: "object", AdditionalProperties: &jsonschema.Schema{Type: "string"}},
				"status": {Type: "string", Enum: []any{"working", "stopped"}},
				"when":   {Type: "string", Format: "date-time"},
				"meta":   {Ref: "#/$defs/Meta"},
			},
			Required: []string{"v", "id"},
			Defs: map[string]*jsonschema.Schema{
				"Meta": {
					Type: "object",
					Properties: map[string]*jsonschema.Schema{
						"owner": {Type: "string"},
					},
					Required: []string{"owner"},
				},
			},
		}
	}
	entry := schema.BaselineEntry{Name: "demo", Version: 1, Tier: schema.TierStable, TopLevel: schema.ShapeObject}
	key := schema.SchemaKey{Name: "demo", Version: 1}

	cases := []struct {
		name     string
		mutate   func() (*schema.Baseline, *schema.Baseline)
		wantRule string
		wantPath string
	}{
		{
			name: "stable_schema_removed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldB := makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()})
				newB := makeTestBaseline(nil, map[schema.SchemaKey]*jsonschema.Schema{})
				return oldB, newB
			},
			wantRule: "schema_removed",
			wantPath: "demo",
		},
		{
			name: "version_bumped_without_keeping_v1",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldB := makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()})
				e2 := entry
				e2.Version = 2
				k2 := schema.SchemaKey{Name: "demo", Version: 2}
				newB := makeTestBaseline([]schema.BaselineEntry{e2}, map[schema.SchemaKey]*jsonschema.Schema{k2: baseObj()})
				return oldB, newB
			},
			wantRule: "schema_removed",
			wantPath: "demo",
		},
		{
			name: "tier_downgraded",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldB := makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()})
				e2 := entry
				e2.Tier = schema.TierExperimental
				newB := makeTestBaseline([]schema.BaselineEntry{e2}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()})
				return oldB, newB
			},
			wantRule: "tier_downgraded",
			wantPath: "demo",
		},
		{
			name: "top_level_shape_changed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldB := makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()})
				e2 := entry
				e2.TopLevel = schema.ShapeArray
				newB := makeTestBaseline([]schema.BaselineEntry{e2}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()})
				return oldB, newB
			},
			wantRule: "top_level_changed",
			wantPath: "demo",
		},
		{
			name: "property_dropped",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				delete(cur.Properties, "note")
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "property_removed",
			wantPath: "demo.note",
		},
		{
			name: "property_renamed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Properties["summary"] = cur.Properties["note"]
				delete(cur.Properties, "note")
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "property_removed",
			wantPath: "demo.note",
		},
		{
			name: "property_type_changed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Properties["count"] = &jsonschema.Schema{Type: "string"}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "type_changed",
			wantPath: "demo.count",
		},
		{
			name: "optional_property_became_required",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Required = append(cur.Required, "note")
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "property_required_added",
			wantPath: "demo.note",
		},
		{
			name: "new_required_property_added",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Properties["extra"] = &jsonschema.Schema{Type: "string"}
				cur.Required = append(cur.Required, "extra")
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "property_required_added",
			wantPath: "demo.extra",
		},
		{
			name: "required_property_became_optional",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Required = []string{"v"}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "property_required_removed",
			wantPath: "demo.id",
		},
		{
			name: "const_changed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Properties["v"] = &jsonschema.Schema{Type: "integer", Const: &v2}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "const_changed",
			wantPath: "demo.v",
		},
		{
			name: "format_changed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Properties["when"] = &jsonschema.Schema{Type: "string", Format: "date"}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "format_changed",
			wantPath: "demo.when",
		},
		{
			name: "enum_value_removed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Properties["status"] = &jsonschema.Schema{Type: "string", Enum: []any{"working"}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "enum_narrowed",
			wantPath: "demo.status",
		},
		{
			name: "minimum_tightened",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Properties["count"] = &jsonschema.Schema{Type: "integer", Minimum: &min5, Maximum: &max10}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "constraint_narrowed",
			wantPath: "demo.count",
		},
		{
			name: "maximum_tightened",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Properties["count"] = &jsonschema.Schema{Type: "integer", Minimum: &min1, Maximum: &max5}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "constraint_narrowed",
			wantPath: "demo.count",
		},
		{
			name: "string_length_and_pattern_tightened",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Properties["note"] = &jsonschema.Schema{Type: "string", MinLength: &minLen2, MaxLength: &maxLen8, Pattern: "^[a-z]+$"}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "constraint_narrowed",
			wantPath: "demo.note",
		},
		{
			name: "array_item_type_changed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Properties["tags"] = &jsonschema.Schema{Type: "array", Items: &jsonschema.Schema{Type: "integer"}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "type_changed",
			wantPath: "demo.tags[]",
		},
		{
			name: "map_value_type_changed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Properties["labels"] = &jsonschema.Schema{Type: "object", AdditionalProperties: &jsonschema.Schema{Type: "integer"}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "type_changed",
			wantPath: "demo.labels.*",
		},
		{
			name: "open_object_closed_with_additional_properties_false",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.AdditionalProperties = &jsonschema.Schema{Not: &jsonschema.Schema{}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "additional_properties_restricted",
			wantPath: "demo.*",
		},
		{
			name: "nested_ref_property_dropped",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				delete(cur.Defs["Meta"].Properties, "owner")
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "property_removed",
			wantPath: "demo.meta.owner",
		},
		{
			name: "escaped_json_pointer_ref_property_dropped",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				mk := func(keepOwner bool) *jsonschema.Schema {
					props := map[string]*jsonschema.Schema{}
					if keepOwner {
						props["owner"] = &jsonschema.Schema{Type: "string"}
					}
					return &jsonschema.Schema{
						Type:       "object",
						Properties: map[string]*jsonschema.Schema{"meta": {Ref: "#/$defs/Meta~1v1~0alpha"}},
						Defs: map[string]*jsonschema.Schema{
							"Meta/v1~alpha": {Type: "object", Properties: props},
						},
					}
				}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: mk(true)}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: mk(false)})
			},
			wantRule: "property_removed",
			wantPath: "demo.meta.owner",
		},
		{
			name: "unresolved_ref_flagged",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.Properties["meta"] = &jsonschema.Schema{Ref: "#/$defs/MissingDef"}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "ref_unresolved",
			wantPath: "demo.meta",
		},
		{
			name: "non_false_not_additional_properties_not_misclassified",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldS := baseObj()
				oldS.AdditionalProperties = &jsonschema.Schema{Not: &jsonschema.Schema{Type: "string"}}
				curS := baseObj()
				curS.AdditionalProperties = &jsonschema.Schema{Not: &jsonschema.Schema{Type: "integer"}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "combinator_changed",
			wantPath: "demo.*",
		},
		{
			name: "multiple_of_introduced",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				mult := 2.0
				cur := baseObj()
				cur.Properties["count"].MultipleOf = &mult
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "constraint_narrowed",
			wantPath: "demo.count",
		},
		{
			name: "allof_introduced",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.AllOf = []*jsonschema.Schema{{Required: []string{"note"}}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "combinator_changed",
			wantPath: "demo",
		},
		{
			name: "anyof_branch_removed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldS := baseObj()
				oldS.Properties["note"] = &jsonschema.Schema{AnyOf: []*jsonschema.Schema{{Type: "string"}, {Type: "integer"}}}
				curS := baseObj()
				curS.Properties["note"] = &jsonschema.Schema{AnyOf: []*jsonschema.Schema{{Type: "string"}}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "combinator_changed",
			wantPath: "demo.note",
		},
		{
			name: "oneof_branch_type_changed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldS := baseObj()
				oldS.Properties["note"] = &jsonschema.Schema{OneOf: []*jsonschema.Schema{{Type: "string"}, {Type: "integer"}}}
				curS := baseObj()
				curS.Properties["note"] = &jsonschema.Schema{OneOf: []*jsonschema.Schema{{Type: "string"}, {Type: "boolean"}}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "type_changed",
			wantPath: "demo.note.oneOf[1]",
		},
		{
			name: "dependent_required_added",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.DependentRequired = map[string][]string{"note": {"status"}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "constraint_narrowed",
			wantPath: "demo.note",
		},
		{
			name: "prefix_items_changed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldS := baseObj()
				oldS.Properties["tags"] = &jsonschema.Schema{Type: "array", PrefixItems: []*jsonschema.Schema{{Type: "string"}}}
				curS := baseObj()
				curS.Properties["tags"] = &jsonschema.Schema{Type: "array", PrefixItems: []*jsonschema.Schema{{Type: "integer"}}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "type_changed",
			wantPath: "demo.tags[0]",
		},
		{
			name: "property_names_added",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				cur := baseObj()
				cur.PropertyNames = &jsonschema.Schema{Pattern: "^[a-z]+$"}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: baseObj()}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cur})
			},
			wantRule: "constraint_narrowed",
			wantPath: "demo.<propertyNames>",
		},
		{
			name: "allof_required_only_added",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldS := baseObj()
				oldS.AllOf = []*jsonschema.Schema{{Required: []string{"id"}}}
				curS := baseObj()
				curS.AllOf = []*jsonschema.Schema{{Required: []string{"id", "note"}}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "property_required_added",
			wantPath: "demo.allOf[0].note",
		},
		{
			name: "allof_required_only_removed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldS := baseObj()
				oldS.AllOf = []*jsonschema.Schema{{Required: []string{"id", "note"}}}
				curS := baseObj()
				curS.AllOf = []*jsonschema.Schema{{Required: []string{"id"}}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "property_required_removed",
			wantPath: "demo.allOf[0].note",
		},
		{
			name: "ref_sibling_max_length_narrowed",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				maxLen := 10
				oldS := baseObj()
				oldS.Defs["HostName"] = &jsonschema.Schema{Type: "string"}
				oldS.Properties["host"] = &jsonschema.Schema{Ref: "#/$defs/HostName"}
				curS := baseObj()
				curS.Defs["HostName"] = &jsonschema.Schema{Type: "string"}
				curS.Properties["host"] = &jsonschema.Schema{Ref: "#/$defs/HostName", MaxLength: &maxLen}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "constraint_narrowed",
			wantPath: "demo.host",
		},
		{
			name: "ref_sibling_required_added",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldS := baseObj()
				curS := baseObj()
				curS.Properties["meta"] = &jsonschema.Schema{Ref: "#/$defs/Meta", Required: []string{"team"}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "property_required_added",
			wantPath: "demo.meta.team",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oldB, newB := tc.mutate()
			got := schema.CheckCompatibility(oldB, newB)
			if len(got) == 0 {
				t.Fatalf("expected breaking change [%s] at %s, got none", tc.wantRule, tc.wantPath)
			}
			matched := slices.ContainsFunc(got, func(f schema.BreakingChange) bool {
				return f.Rule == tc.wantRule && f.Path == tc.wantPath
			})
			if !matched {
				t.Fatalf("got findings %+v, want rule=%q path=%q", got, tc.wantRule, tc.wantPath)
			}
		})
	}
}

func TestCheckCompatibilityAllowsAdditiveAndExperimentalChanges(t *testing.T) {
	v1Float := any(float64(1))
	v1Int := any(1)
	min5 := 5.0
	min1 := 1.0

	oldStable := &jsonschema.Schema{
		Type:  "object",
		Title: "Old title",
		Properties: map[string]*jsonschema.Schema{
			"v":      {Type: "integer", Const: &v1Float},
			"id":     {Type: "string", Description: "old doc"},
			"count":  {Type: "integer", Minimum: &min5},
			"status": {Type: "string", Enum: []any{"working"}},
			"meta":   {Ref: "#/$defs/OldMeta"},
		},
		Required: []string{"v", "id"},
		Defs: map[string]*jsonschema.Schema{
			"OldMeta": {
				Type:       "object",
				Properties: map[string]*jsonschema.Schema{"owner": {Type: "string"}},
				Required:   []string{"owner"},
			},
		},
	}
	// Refactored internal $defs name, updated docs, added optional property,
	// loosened minimum, added enum value, int const matching float64 const.
	newStable := &jsonschema.Schema{
		Type:  "object",
		Title: "New clearer title",
		Properties: map[string]*jsonschema.Schema{
			"v":      {Type: "integer", Const: &v1Int},
			"id":     {Type: "string", Description: "new doc"},
			"count":  {Type: "integer", Minimum: &min1},
			"status": {Type: "string", Enum: []any{"working", "waiting"}},
			"added":  {Type: "boolean", Description: "additive optional flag"},
			"meta":   {Ref: "#/$defs/RenamedMeta"},
		},
		Required: []string{"v", "id"},
		Defs: map[string]*jsonschema.Schema{
			"RenamedMeta": {
				Type: "object",
				Properties: map[string]*jsonschema.Schema{
					"owner": {Type: "string"},
					"team":  {Type: "string"},
				},
				Required: []string{"owner"},
			},
		},
	}

	stableKey := schema.SchemaKey{Name: "demo", Version: 1}
	expKey := schema.SchemaKey{Name: "proto_exp", Version: 1}
	newSchemaKey := schema.SchemaKey{Name: "added_shape", Version: 1}
	v2Key := schema.SchemaKey{Name: "demo", Version: 2}

	oldB := makeTestBaseline(
		[]schema.BaselineEntry{
			{Name: "demo", Version: 1, Tier: schema.TierStable, TopLevel: schema.ShapeObject},
			{Name: "proto_exp", Version: 1, Tier: schema.TierExperimental, TopLevel: schema.ShapeObject},
		},
		map[schema.SchemaKey]*jsonschema.Schema{
			stableKey: oldStable,
			expKey:    {Type: "object", Properties: map[string]*jsonschema.Schema{"old_only": {Type: "string"}}},
		},
	)
	newB := makeTestBaseline(
		[]schema.BaselineEntry{
			{Name: "demo", Version: 1, Tier: schema.TierStable, TopLevel: schema.ShapeObject},
			// v2 served alongside v1 is allowed.
			{Name: "demo", Version: 2, Tier: schema.TierStable, TopLevel: schema.ShapeObject},
			// Experimental schema promoted to stable with breaking changes is allowed.
			{Name: "proto_exp", Version: 1, Tier: schema.TierStable, TopLevel: schema.ShapeArray},
			// Brand-new schema is allowed.
			{Name: "added_shape", Version: 1, Tier: schema.TierStable, TopLevel: schema.ShapeObject},
		},
		map[schema.SchemaKey]*jsonschema.Schema{
			stableKey:    newStable,
			v2Key:        {Type: "object"},
			expKey:       {Type: "object", Properties: map[string]*jsonschema.Schema{"renamed": {Type: "integer"}}},
			newSchemaKey: {Type: "object"},
		},
	)

	if got := schema.CheckCompatibility(oldB, newB); len(got) != 0 {
		t.Fatalf("expected no breaking changes for additive/experimental evolution, got: %+v", got)
	}
}

func TestCheckCompatibilityHandlesCyclicRefs(t *testing.T) {
	cyc := func() *jsonschema.Schema {
		return &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"name": {Type: "string"},
				"next": {Ref: "#/$defs/Node"},
			},
			Defs: map[string]*jsonschema.Schema{
				"Node": {
					Type: "object",
					Properties: map[string]*jsonschema.Schema{
						"name": {Type: "string"},
						"next": {Ref: "#/$defs/Node"},
					},
				},
			},
		}
	}
	entry := schema.BaselineEntry{Name: "node", Version: 1, Tier: schema.TierStable, TopLevel: schema.ShapeObject}
	key := schema.SchemaKey{Name: "node", Version: 1}
	oldB := makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cyc()})
	newB := makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: cyc()})
	if got := schema.CheckCompatibility(oldB, newB); len(got) != 0 {
		t.Fatalf("cyclic schema produced unexpected findings: %+v", got)
	}
}
