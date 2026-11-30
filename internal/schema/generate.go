package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
)

// Generate builds the Draft 2020-12 JSON Schema for the named registry entry.
func Generate(name string) (*jsonschema.Schema, error) {
	e, ok := Lookup(name)
	if !ok {
		return nil, fmt.Errorf("unknown schema %q", name)
	}
	return generateEntry(e)
}

// GenerateAll builds Draft 2020-12 JSON Schemas for every registered entry.
func GenerateAll() (map[string]*jsonschema.Schema, error) {
	out := make(map[string]*jsonschema.Schema, len(entries))
	for _, e := range entries {
		s, err := generateEntry(e)
		if err != nil {
			return nil, fmt.Errorf("generate schema %q: %w", e.Name, err)
		}
		out[e.Name] = s
	}
	return out, nil
}

// Marshal encodes s as indented JSON with a trailing newline.
func Marshal(s *jsonschema.Schema) ([]byte, error) {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode JSON schema: %w", err)
	}
	return append(raw, '\n'), nil
}

// Validate validates a single JSON object document against the named schema.
func Validate(name string, raw []byte) error {
	rs, err := resolveSchema(name)
	if err != nil {
		return err
	}
	var val any
	if err := json.Unmarshal(raw, &val); err != nil {
		return fmt.Errorf("decode JSON for schema %q: %w", name, err)
	}
	if err := rs.Validate(val); err != nil {
		return fmt.Errorf("validate against schema %q: %w", name, err)
	}
	return nil
}

// ValidateCLIOutput validates a CLI --json payload against the named schema.
// When raw is a JSON array, each element is validated against the object schema.
func ValidateCLIOutput(name string, raw []byte) error {
	rs, err := resolveSchema(name)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	var val any
	if err := json.Unmarshal(trimmed, &val); err != nil {
		return fmt.Errorf("decode JSON for schema %q: %w", name, err)
	}
	if arr, ok := val.([]any); ok {
		for i, item := range arr {
			if err := rs.Validate(item); err != nil {
				return fmt.Errorf("validate item %d against schema %q: %w", i, name, err)
			}
		}
		return nil
	}
	if err := rs.Validate(val); err != nil {
		return fmt.Errorf("validate against schema %q: %w", name, err)
	}
	return nil
}

func resolveSchema(name string) (*jsonschema.Resolved, error) {
	s, err := Generate(name)
	if err != nil {
		return nil, err
	}
	rs, err := s.Resolve(nil)
	if err != nil {
		return nil, fmt.Errorf("resolve schema %q: %w", name, err)
	}
	return rs, nil
}

func generateEntry(e Entry) (*jsonschema.Schema, error) {
	opts := &jsonschema.ForOptions{
		TypeSchemas: map[reflect.Type]*jsonschema.Schema{
			reflect.TypeFor[time.Time]():       {Type: "string", Format: "date-time"},
			reflect.TypeFor[json.RawMessage](): {},
		},
	}
	s, err := jsonschema.ForType(e.goType, opts)
	if err != nil {
		return nil, fmt.Errorf("infer schema %q: %w", e.Name, err)
	}
	if s == nil {
		return nil, errors.New("inferred nil schema")
	}
	normalizeSchema(s)
	s.Schema = Draft202012
	s.ID = e.ID()
	s.Title = e.Title
	s.Description = e.Summary
	if vProp, ok := s.Properties["v"]; ok {
		v := any(e.Version)
		vProp.Const = &v
	}
	return s, nil
}

// normalizeSchema aligns inferred schemas with the project's JSON contract:
// clients omit unset values instead of writing null (cli-spec 7.2 rule 6), and
// callers must ignore unknown keys added in later releases (rule 9).
func normalizeSchema(s *jsonschema.Schema) {
	if s == nil {
		return
	}
	stripNullType(s)
	if len(s.Properties) > 0 && isFalseSchema(s.AdditionalProperties) {
		s.AdditionalProperties = nil
	}
	normalizeSchema(s.Items)
	normalizeSchema(s.AdditionalProperties)
	for _, prop := range s.Properties {
		normalizeSchema(prop)
	}
	for _, def := range s.Defs {
		normalizeSchema(def)
	}
}

func stripNullType(s *jsonschema.Schema) {
	if len(s.Types) == 0 {
		return
	}
	nonNull := make([]string, 0, len(s.Types))
	for _, t := range s.Types {
		if t != "null" {
			nonNull = append(nonNull, t)
		}
	}
	switch len(nonNull) {
	case 0:
		return
	case 1:
		s.Type = nonNull[0]
		s.Types = nil
	default:
		s.Types = nonNull
	}
}

func isFalseSchema(s *jsonschema.Schema) bool {
	return s != nil && s.Not != nil && s.Type == "" && len(s.Types) == 0 && len(s.Properties) == 0
}
