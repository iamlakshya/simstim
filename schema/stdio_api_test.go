package schema_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/iamlakshya/simstim/schema"
)

func TestLookupLocalRefCanonicalIDAndSchemaListTopLevelDoc(t *testing.T) {
	root := &jsonschema.Schema{
		Defs:        map[string]*jsonschema.Schema{"a/b~c": {Type: "string"}},
		Definitions: map[string]*jsonschema.Schema{"legacy": {Type: "integer"}},
	}
	if got := schema.LookupLocalRef(root, "#/$defs/a~1b~0c"); got == nil || got.Type != "string" {
		t.Fatalf("LookupLocalRef($defs) = %+v, want string", got)
	}
	if got := schema.LookupLocalRef(root, "#/definitions/legacy"); got == nil || got.Type != "integer" {
		t.Fatalf("LookupLocalRef(definitions) = %+v, want integer", got)
	}
	if got := schema.LookupLocalRef(root, "#/$defs/missing"); got != nil {
		t.Fatalf("LookupLocalRef(missing) = %+v, want nil", got)
	}

	kPlain, ok1 := schema.CanonicalJSONRPCID(json.RawMessage(`"a"`))
	kEsc, ok2 := schema.CanonicalJSONRPCID(json.RawMessage(`"\u0061"`))
	if !ok1 || !ok2 || kPlain != kEsc {
		t.Fatalf("string ID canonicalisation mismatch: %q (%v) vs %q (%v)", kPlain, ok1, kEsc, ok2)
	}
	kHTML, ok3 := schema.CanonicalJSONRPCID(json.RawMessage(`"a<b"`))
	kHTMLEsc, ok4 := schema.CanonicalJSONRPCID(json.RawMessage(`"a\u003cb"`))
	if !ok3 || !ok4 || kHTML != kHTMLEsc {
		t.Fatalf("HTML-escaped string ID mismatch: %q (%v) vs %q (%v)", kHTML, ok3, kHTMLEsc, ok4)
	}
	kNum, okNum := schema.CanonicalJSONRPCID(json.RawMessage(`1`))
	kStrNum, okStrNum := schema.CanonicalJSONRPCID(json.RawMessage(`"1"`))
	if !okNum || !okStrNum || kNum == kStrNum {
		t.Fatalf("number vs string ID collision: %q (%v) vs %q (%v)", kNum, okNum, kStrNum, okStrNum)
	}
	if _, ok := schema.CanonicalJSONRPCID(json.RawMessage(`null`)); ok {
		t.Error("CanonicalJSONRPCID(null) returned ok=true, want false")
	}

	s, err := schema.Generate("schema_list")
	if err != nil {
		t.Fatalf("Generate(schema_list): %v", err)
	}
	desc := s.Properties["schemas"].Items.Properties["top_level"].Description
	if !strings.Contains(desc, "stream,") && !strings.Contains(desc, "stream ") {
		t.Errorf("schema_list schemas[].top_level description = %q, want standalone stream listed", desc)
	}
}

func TestAPIMethodParamsForResolvesRefsTimeAndErrors(t *testing.T) {
	type nestedFilter struct {
		Host string `json:"host" jsonschema:"Host filter."`
	}
	type sampleParams struct {
		Since  time.Time    `json:"since" jsonschema:"Cutoff timestamp."`
		Filter nestedFilter `json:"filter" jsonschema:"Nested filter object."`
	}
	params, err := schema.APIMethodParamsForErr[sampleParams]()
	if err != nil {
		t.Fatalf("APIMethodParamsForErr[sampleParams]: %v", err)
	}
	byName := map[string]schema.APIMethodParam{}
	for _, p := range params {
		byName[p.Name] = p
	}
	if got := byName["since"].Type; got != "string" {
		t.Errorf("since.Type = %q, want string", got)
	}
	if got := byName["filter"].Type; got != "object" {
		t.Errorf("filter.Type = %q, want object (not any)", got)
	}

	type badParams struct {
		Callback func() `json:"callback"`
	}
	if _, err := schema.APIMethodParamsForErr[badParams](); err == nil {
		t.Error("APIMethodParamsForErr[badParams] succeeded, want inference error")
	}
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_ = schema.APIMethodParamsFor[badParams]()
	}()
	if !panicked {
		t.Error("APIMethodParamsFor[badParams] did not panic on inference error")
	}
}
