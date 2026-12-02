package schema_test

import (
	"slices"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/iamlakshya/simstim/internal/schema"
)

func baseCompatTestObj() *jsonschema.Schema {
	v1 := any(float64(1))
	min1 := 1.0
	max10 := 10.0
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

type compatBreakingCase struct {
	name     string
	mutate   func() (*schema.Baseline, *schema.Baseline)
	wantRule string
	wantPath string
}

func runCompatBreakingCases(t *testing.T, cases []compatBreakingCase) {
	t.Helper()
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

func TestCheckCompatibilityDetectsBreakingChanges(t *testing.T) {
	v2 := any(float64(2))
	min1 := 1.0
	min5 := 5.0
	max10 := 10.0
	max5 := 5.0
	minLen2 := 2
	maxLen8 := 8
	baseObj := baseCompatTestObj
	entry := schema.BaselineEntry{Name: "demo", Version: 1, Tier: schema.TierStable, TopLevel: schema.ShapeObject}
	key := schema.SchemaKey{Name: "demo", Version: 1}

	cases := []compatBreakingCase{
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
	}
	runCompatBreakingCases(t, cases)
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
