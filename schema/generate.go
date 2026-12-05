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

// ValidateCLIOutput validates a CLI --json payload against the named schema,
// enforcing the entry's registered TopLevel shape (array, object or stream).
func ValidateCLIOutput(name string, raw []byte) error {
	e, ok := Lookup(name)
	if !ok {
		return fmt.Errorf("unknown schema %q", name)
	}
	rs, err := resolveEntry(e)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	switch e.TopLevel {
	case ShapeStream:
		return validateStreamOutput(name, e.TopLevel, rs, raw)
	case ShapeArrayOrStream:
		if len(trimmed) > 0 && trimmed[0] == '[' {
			return validateSingleOrArrayOutput(name, e.TopLevel, rs, trimmed, true)
		}
		return validateStreamOutput(name, e.TopLevel, rs, raw)
	case ShapeObject:
		return validateSingleOrArrayOutput(name, e.TopLevel, rs, trimmed, false)
	case ShapeArray:
		return validateSingleOrArrayOutput(name, e.TopLevel, rs, trimmed, true)
	case ShapeArrayOrObject:
		return validateArrayOrObjectOutput(name, rs, trimmed)
	default:
		return fmt.Errorf("schema %q has unknown top-level shape %q", name, e.TopLevel)
	}
}

func validateStreamOutput(name, shape string, rs *jsonschema.Resolved, raw []byte) error {
	lines := bytes.Split(raw, []byte{'\n'})
	seen := 0
	for i, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		seen++
		var val any
		if err := json.Unmarshal(trimmed, &val); err != nil {
			return fmt.Errorf("decode JSON line %d for schema %q: %w", i+1, name, err)
		}
		if _, isArr := val.([]any); isArr {
			return fmt.Errorf("schema %q expects a top-level %s, got JSON array on line %d", name, shape, i+1)
		}
		if err := rs.Validate(val); err != nil {
			return fmt.Errorf("validate line %d against schema %q: %w", i+1, name, err)
		}
	}
	if seen == 0 {
		return fmt.Errorf("decode JSON for schema %q: empty stream", name)
	}
	return nil
}

func validateSingleOrArrayOutput(name, shape string, rs *jsonschema.Resolved, trimmed []byte, wantArray bool) error {
	var val any
	if err := json.Unmarshal(trimmed, &val); err != nil {
		return fmt.Errorf("decode JSON for schema %q: %w", name, err)
	}
	arr, isArr := val.([]any)
	if wantArray && !isArr {
		return fmt.Errorf("schema %q expects a top-level JSON array, got single value", name)
	}
	if !wantArray && isArr {
		return fmt.Errorf("schema %q expects a top-level %s, got JSON array", name, shape)
	}
	if isArr {
		return validateArrayItems(name, rs, arr)
	}
	if err := rs.Validate(val); err != nil {
		return fmt.Errorf("validate against schema %q: %w", name, err)
	}
	return nil
}

func validateArrayOrObjectOutput(name string, rs *jsonschema.Resolved, trimmed []byte) error {
	var val any
	if err := json.Unmarshal(trimmed, &val); err != nil {
		return fmt.Errorf("decode JSON for schema %q: %w", name, err)
	}
	if arr, isArr := val.([]any); isArr {
		return validateArrayItems(name, rs, arr)
	}
	if err := rs.Validate(val); err != nil {
		return fmt.Errorf("validate against schema %q: %w", name, err)
	}
	return nil
}

func validateArrayItems(name string, rs *jsonschema.Resolved, arr []any) error {
	for i, item := range arr {
		if err := rs.Validate(item); err != nil {
			return fmt.Errorf("validate item %d against schema %q: %w", i, name, err)
		}
	}
	return nil
}

func resolveSchema(name string) (*jsonschema.Resolved, error) {
	e, ok := Lookup(name)
	if !ok {
		return nil, fmt.Errorf("unknown schema %q", name)
	}
	return resolveEntry(e)
}

func resolveEntry(e Entry) (*jsonschema.Resolved, error) {
	s, err := generateEntry(e)
	if err != nil {
		return nil, err
	}
	rs, err := s.Resolve(nil)
	if err != nil {
		return nil, fmt.Errorf("resolve schema %q: %w", e.Name, err)
	}
	return rs, nil
}

func schemaForOptions() *jsonschema.ForOptions {
	return &jsonschema.ForOptions{
		TypeSchemas: map[reflect.Type]*jsonschema.Schema{
			reflect.TypeFor[time.Time]():       {Type: "string", Format: "date-time"},
			reflect.TypeFor[json.RawMessage](): {},
		},
	}
}

func generateEntry(e Entry) (*jsonschema.Schema, error) {
	s, err := jsonschema.ForType(e.goType, schemaForOptions())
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
	if len(s.Properties) > 0 && IsFalseSchema(s.AdditionalProperties) {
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

// IsFalseSchema reports whether s is the JSON Schema boolean false schema
// (represented by jsonschema-go as &jsonschema.Schema{Not: &jsonschema.Schema{}}).
func IsFalseSchema(s *jsonschema.Schema) bool {
	if s == nil || s.Not == nil {
		return false
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return false
	}
	return bytes.Equal(raw, []byte("false")) ||
		bytes.Equal(raw, []byte(`{"not":{}}`)) ||
		bytes.Equal(raw, []byte(`{"not":true}`))
}
