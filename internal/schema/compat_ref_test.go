package schema_test

import (
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/iamlakshya/simstim/internal/schema"
)

func TestCheckCompatibilityRefsAndCombinators(t *testing.T) {
	baseObj := baseCompatTestObj
	entry := schema.BaselineEntry{Name: "demo", Version: 1, Tier: schema.TierStable, TopLevel: schema.ShapeObject}
	key := schema.SchemaKey{Name: "demo", Version: 1}

	cases := []compatBreakingCase{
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
		{
			name: "ref_sibling_disjoint_type_becomes_unsatisfiable",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldS := baseObj()
				oldS.Defs["Str"] = &jsonschema.Schema{Type: "string"}
				oldS.Properties["any_field"] = &jsonschema.Schema{}
				curS := baseObj()
				curS.Defs["Str"] = &jsonschema.Schema{Type: "string"}
				curS.Properties["any_field"] = &jsonschema.Schema{Ref: "#/$defs/Str", Type: "integer"}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "combinator_changed",
			wantPath: "demo.any_field",
		},
		{
			name: "ref_sibling_number_and_integer_intersection_catches_minimum",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				minVal := 1.0
				oldS := baseObj()
				oldS.Defs["Num"] = &jsonschema.Schema{Type: "number"}
				oldS.Properties["count"] = &jsonschema.Schema{Ref: "#/$defs/Num", Type: "integer"}
				curS := baseObj()
				curS.Defs["Num"] = &jsonschema.Schema{Type: "number"}
				curS.Properties["count"] = &jsonschema.Schema{Ref: "#/$defs/Num", Type: "integer", Minimum: &minVal}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "constraint_narrowed",
			wantPath: "demo.count",
		},
		{
			name: "ref_sibling_integer_and_number_intersection_catches_maximum",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				maxVal := 10.0
				oldS := baseObj()
				oldS.Defs["Int"] = &jsonschema.Schema{Type: "integer"}
				oldS.Properties["count"] = &jsonschema.Schema{Ref: "#/$defs/Int", Type: "number"}
				curS := baseObj()
				curS.Defs["Int"] = &jsonschema.Schema{Type: "integer"}
				curS.Properties["count"] = &jsonschema.Schema{Ref: "#/$defs/Int", Type: "number", Maximum: &maxVal}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "constraint_narrowed",
			wantPath: "demo.count",
		},
		{
			name: "ref_sibling_union_number_integer_intersection_catches_minimum",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				minVal := 0.0
				oldS := baseObj()
				oldS.Defs["NumOrStr"] = &jsonschema.Schema{Types: []string{"number", "string"}}
				oldS.Properties["count"] = &jsonschema.Schema{Ref: "#/$defs/NumOrStr", Types: []string{"integer", "null"}}
				curS := baseObj()
				curS.Defs["NumOrStr"] = &jsonschema.Schema{Types: []string{"number", "string"}}
				curS.Properties["count"] = &jsonschema.Schema{Ref: "#/$defs/NumOrStr", Types: []string{"integer", "null"}, Minimum: &minVal}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "constraint_narrowed",
			wantPath: "demo.count",
		},
		{
			name: "ref_sibling_disjoint_enum_becomes_unsatisfiable",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldS := baseObj()
				oldS.Defs["Tag"] = &jsonschema.Schema{Enum: []any{"a", "b"}}
				oldS.Properties["tag"] = &jsonschema.Schema{Ref: "#/$defs/Tag", Enum: []any{"a", "c"}}
				curS := baseObj()
				curS.Defs["Tag"] = &jsonschema.Schema{Enum: []any{"b"}}
				curS.Properties["tag"] = &jsonschema.Schema{Ref: "#/$defs/Tag", Enum: []any{"a", "c"}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "combinator_changed",
			wantPath: "demo.tag",
		},
		{
			name: "ref_sibling_conflicting_const_becomes_unsatisfiable",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				constA := any("a")
				constB := any("b")
				oldS := baseObj()
				oldS.Defs["Tag"] = &jsonschema.Schema{Const: &constA}
				oldS.Properties["tag"] = &jsonschema.Schema{Ref: "#/$defs/Tag", Const: &constA}
				curS := baseObj()
				curS.Defs["Tag"] = &jsonschema.Schema{Const: &constB}
				curS.Properties["tag"] = &jsonschema.Schema{Ref: "#/$defs/Tag", Const: &constA}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "combinator_changed",
			wantPath: "demo.tag",
		},
		{
			name: "ref_sibling_conflicting_format_preserved",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldS := baseObj()
				oldS.Defs["Stamp"] = &jsonschema.Schema{Type: "string", Format: "date-time"}
				oldS.Properties["stamp"] = &jsonschema.Schema{Ref: "#/$defs/Stamp"}
				curS := baseObj()
				curS.Defs["Stamp"] = &jsonschema.Schema{Type: "string", Format: "date-time"}
				curS.Properties["stamp"] = &jsonschema.Schema{Ref: "#/$defs/Stamp", Format: "uuid"}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "combinator_changed",
			wantPath: "demo.stamp",
		},
		{
			name: "empty_enum_introduced_is_breaking",
			mutate: func() (*schema.Baseline, *schema.Baseline) {
				oldS := baseObj()
				curS := baseObj()
				curS.Properties["note"] = &jsonschema.Schema{Type: "string", Enum: []any{}}
				return makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: oldS}),
					makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: curS})
			},
			wantRule: "enum_narrowed",
			wantPath: "demo.note",
		},
	}
	runCompatBreakingCases(t, cases)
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

	// Adding a breaking sibling constraint on the recursive $ref must still be caught.
	tight := cyc()
	tight.Defs["Node"].Properties["next"] = &jsonschema.Schema{
		Ref:      "#/$defs/Node",
		Required: []string{"name"},
	}
	tightB := makeTestBaseline([]schema.BaselineEntry{entry}, map[schema.SchemaKey]*jsonschema.Schema{key: tight})
	got := schema.CheckCompatibility(oldB, tightB)
	if len(got) == 0 || got[0].Rule != "property_required_added" || got[0].Path != "node.next.next.name" {
		t.Fatalf("recursive $ref sibling constraint findings = %+v, want property_required_added at node.next.next.name", got)
	}
}
