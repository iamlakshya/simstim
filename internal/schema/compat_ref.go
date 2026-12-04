package schema

import (
	"maps"
	"slices"

	"github.com/google/jsonschema-go/jsonschema"

	pub "github.com/iamlakshya/simstim/schema"
)

// resolveRef follows local $ref chains under root using the shared
// schema.LookupLocalRef helper and folds Draft 2020-12 sibling keywords from
// referring nodes onto the resolved target so constraints next to $ref are
// preserved during compatibility comparison.
func resolveRef(root, node *jsonschema.Schema) (string, *jsonschema.Schema, string) {
	if node == nil || node.Ref == "" {
		return "", node, ""
	}
	seen := map[string]bool{}
	var chain []*jsonschema.Schema
	var lastRef string
	cur := node
	for cur != nil && cur.Ref != "" {
		if seen[cur.Ref] {
			break
		}
		seen[cur.Ref] = true
		chain = append(chain, cur)
		lastRef = cur.Ref
		target := pub.LookupLocalRef(root, cur.Ref)
		if target == nil {
			return lastRef, nil, cur.Ref
		}
		cur = target
	}
	if cur == nil {
		return lastRef, nil, ""
	}
	hasSiblings := false
	for _, refNode := range chain {
		if hasSiblingConstraints(refNode) {
			hasSiblings = true
			break
		}
	}
	if !hasSiblings {
		return lastRef, cur, ""
	}
	merged := *cur
	merged.Ref = ""
	for i := len(chain) - 1; i >= 0; i-- {
		if hasSiblingConstraints(chain[i]) {
			mergeSchemaSibling(&merged, chain[i])
		}
	}
	return lastRef, &merged, ""
}

func hasSiblingConstraints(s *jsonschema.Schema) bool {
	if s == nil {
		return false
	}
	return hasScalarOrBoundSiblings(s) || hasStructuralSiblings(s)
}

func hasScalarOrBoundSiblings(s *jsonschema.Schema) bool {
	return s.Type != "" || len(s.Types) > 0 || s.Const != nil || s.Format != "" ||
		s.Enum != nil || s.Minimum != nil || s.ExclusiveMinimum != nil ||
		s.Maximum != nil || s.ExclusiveMaximum != nil || s.MinLength != nil ||
		s.MaxLength != nil || s.MinItems != nil || s.MaxItems != nil ||
		s.MinProperties != nil || s.MaxProperties != nil || s.UniqueItems ||
		s.Pattern != "" || s.MultipleOf != nil
}

func hasStructuralSiblings(s *jsonschema.Schema) bool {
	return len(s.Required) > 0 || len(s.Properties) > 0 || s.Items != nil ||
		s.AdditionalProperties != nil || len(s.DependentRequired) > 0 ||
		s.PropertyNames != nil || len(s.PrefixItems) > 0 || s.Not != nil ||
		len(s.AllOf) > 0 || len(s.AnyOf) > 0 || len(s.OneOf) > 0
}

func mergeSchemaSibling(dst, sib *jsonschema.Schema) {
	if pub.IsFalseSchema(dst) || pub.IsFalseSchema(sib) {
		*dst = jsonschema.Schema{Not: &jsonschema.Schema{}}
		return
	}
	if mergeScalarSiblings(dst, sib) {
		*dst = jsonschema.Schema{Not: &jsonschema.Schema{}}
		return
	}
	mergeBoundSiblings(dst, sib)
	mergeStructuralSiblings(dst, sib)
}

// mergeScalarSiblings folds scalar sibling constraints onto dst and returns
// true when the conjunction is unsatisfiable (empty type/enum intersection or
// conflicting const values).
func mergeScalarSiblings(dst, sib *jsonschema.Schema) bool {
	sibTypes := effectiveTypes(sib)
	if len(sibTypes) > 0 {
		dstTypes := effectiveTypes(dst)
		if len(dstTypes) == 0 {
			dst.Type = sib.Type
			dst.Types = slices.Clone(sib.Types)
		} else {
			inter := intersectSchemaTypes(dstTypes, sibTypes)
			if len(inter) == 0 {
				return true
			}
			dst.Type = ""
			dst.Types = nil
			if len(inter) == 1 {
				dst.Type = inter[0]
			} else {
				dst.Types = inter
			}
		}
	}
	if sib.Const != nil {
		if dst.Const == nil {
			dst.Const = sib.Const
		} else if !equalConst(dst.Const, sib.Const) {
			return true
		}
	}
	if sib.Format != "" {
		if dst.Format == "" {
			dst.Format = sib.Format
		} else if dst.Format != sib.Format {
			dst.AllOf = append(slices.Clone(dst.AllOf), &jsonschema.Schema{Format: sib.Format})
		}
	}
	if sib.Enum != nil {
		merged, ok := mergeEnum(dst.Enum, sib.Enum)
		if !ok {
			return true
		}
		dst.Enum = merged
	}
	return false
}

func mergeBoundSiblings(dst, sib *jsonschema.Schema) {
	dst.Minimum = stricterMinFloat(dst.Minimum, sib.Minimum)
	dst.ExclusiveMinimum = stricterMinFloat(dst.ExclusiveMinimum, sib.ExclusiveMinimum)
	dst.Maximum = stricterMaxFloat(dst.Maximum, sib.Maximum)
	dst.ExclusiveMaximum = stricterMaxFloat(dst.ExclusiveMaximum, sib.ExclusiveMaximum)
	dst.MinLength = stricterMinInt(dst.MinLength, sib.MinLength)
	dst.MaxLength = stricterMaxInt(dst.MaxLength, sib.MaxLength)
	dst.MinItems = stricterMinInt(dst.MinItems, sib.MinItems)
	dst.MaxItems = stricterMaxInt(dst.MaxItems, sib.MaxItems)
	dst.MinProperties = stricterMinInt(dst.MinProperties, sib.MinProperties)
	dst.MaxProperties = stricterMaxInt(dst.MaxProperties, sib.MaxProperties)
	dst.UniqueItems = dst.UniqueItems || sib.UniqueItems
	if sib.Pattern != "" {
		if dst.Pattern == "" {
			dst.Pattern = sib.Pattern
		} else if dst.Pattern != sib.Pattern {
			dst.AllOf = append(slices.Clone(dst.AllOf), &jsonschema.Schema{Pattern: sib.Pattern})
		}
	}
	if sib.MultipleOf != nil {
		if dst.MultipleOf == nil {
			dst.MultipleOf = sib.MultipleOf
		} else if *dst.MultipleOf != *sib.MultipleOf {
			dst.AllOf = append(slices.Clone(dst.AllOf), &jsonschema.Schema{MultipleOf: sib.MultipleOf})
		}
	}
}

func mergeStructuralSiblings(dst, sib *jsonschema.Schema) {
	if len(sib.Required) > 0 {
		dst.Required = unionStrings(dst.Required, sib.Required)
	}
	if len(sib.Properties) > 0 {
		props := maps.Clone(dst.Properties)
		if props == nil {
			props = make(map[string]*jsonschema.Schema, len(sib.Properties))
		}
		for _, k := range sortedKeys(sib.Properties) {
			sp := sib.Properties[k]
			if existing, ok := props[k]; ok {
				props[k] = &jsonschema.Schema{AllOf: []*jsonschema.Schema{existing, sp}}
			} else {
				props[k] = sp
			}
		}
		dst.Properties = props
	}
	mergeContainerSiblings(dst, sib)
	mergeCombinatorSiblings(dst, sib)
}

func mergeContainerSiblings(dst, sib *jsonschema.Schema) {
	if sib.Items != nil {
		if dst.Items == nil {
			dst.Items = sib.Items
		} else {
			dst.AllOf = append(slices.Clone(dst.AllOf), &jsonschema.Schema{Items: sib.Items})
		}
	}
	if sib.AdditionalProperties != nil {
		switch {
		case dst.AdditionalProperties == nil, pub.IsFalseSchema(sib.AdditionalProperties):
			dst.AdditionalProperties = sib.AdditionalProperties
		default:
			dst.AllOf = append(slices.Clone(dst.AllOf), &jsonschema.Schema{AdditionalProperties: sib.AdditionalProperties})
		}
	}
	if len(sib.DependentRequired) > 0 {
		dep := make(map[string][]string, len(dst.DependentRequired)+len(sib.DependentRequired))
		for k, v := range dst.DependentRequired {
			dep[k] = slices.Clone(v)
		}
		for k, v := range sib.DependentRequired {
			dep[k] = unionStrings(dep[k], v)
		}
		dst.DependentRequired = dep
	}
	if sib.PropertyNames != nil {
		if dst.PropertyNames == nil {
			dst.PropertyNames = sib.PropertyNames
		} else {
			dst.AllOf = append(slices.Clone(dst.AllOf), &jsonschema.Schema{PropertyNames: sib.PropertyNames})
		}
	}
	if len(sib.PrefixItems) > 0 {
		if len(dst.PrefixItems) == 0 {
			dst.PrefixItems = slices.Clone(sib.PrefixItems)
		} else {
			dst.AllOf = append(slices.Clone(dst.AllOf), &jsonschema.Schema{PrefixItems: slices.Clone(sib.PrefixItems)})
		}
	}
}

func mergeCombinatorSiblings(dst, sib *jsonschema.Schema) {
	if sib.Not != nil {
		if dst.Not == nil {
			dst.Not = sib.Not
		} else {
			dst.AllOf = append(slices.Clone(dst.AllOf), &jsonschema.Schema{Not: sib.Not})
		}
	}
	if len(sib.AllOf) > 0 {
		dst.AllOf = append(slices.Clone(dst.AllOf), sib.AllOf...)
	}
	if len(sib.AnyOf) > 0 {
		if len(dst.AnyOf) == 0 {
			dst.AnyOf = slices.Clone(sib.AnyOf)
		} else {
			dst.AllOf = append(slices.Clone(dst.AllOf), &jsonschema.Schema{AnyOf: slices.Clone(sib.AnyOf)})
		}
	}
	if len(sib.OneOf) > 0 {
		if len(dst.OneOf) == 0 {
			dst.OneOf = slices.Clone(sib.OneOf)
		} else {
			dst.AllOf = append(slices.Clone(dst.AllOf), &jsonschema.Schema{OneOf: slices.Clone(sib.OneOf)})
		}
	}
}

func mergeEnum(dst, sib []any) ([]any, bool) {
	if sib == nil {
		return dst, true
	}
	if len(sib) == 0 {
		return nil, false
	}
	if dst == nil {
		return slices.Clone(sib), true
	}
	if len(dst) == 0 {
		return nil, false
	}
	allowed := make(map[string]bool, len(sib))
	for _, v := range sib {
		allowed[canonicalJSON(v)] = true
	}
	out := make([]any, 0, len(dst))
	for _, v := range dst {
		if allowed[canonicalJSON(v)] {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// intersectSchemaTypes intersects two JSON Schema type sets semantically.
// In JSON Schema, "integer" is a subset of "number", so number ∩ integer = integer.
func intersectSchemaTypes(a, b []string) []string {
	setA := toStringSet(a)
	setB := toStringSet(b)
	var out []string
	for _, s := range a {
		if setB[s] {
			out = append(out, s)
		}
	}
	if (!setA["number"] || !setB["number"]) && ((setA["number"] && setB["integer"]) || (setA["integer"] && setB["number"])) {
		out = append(out, "integer")
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func unionStrings(a, b []string) []string {
	seen := toStringSet(a)
	out := slices.Clone(a)
	for _, s := range b {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func stricterMinFloat(a, b *float64) *float64 {
	if b == nil {
		return a
	}
	if a == nil || *b > *a {
		return b
	}
	return a
}

func stricterMaxFloat(a, b *float64) *float64 {
	if b == nil {
		return a
	}
	if a == nil || *b < *a {
		return b
	}
	return a
}

func stricterMinInt(a, b *int) *int {
	if b == nil {
		return a
	}
	if a == nil || *b > *a {
		return b
	}
	return a
}

func stricterMaxInt(a, b *int) *int {
	if b == nil {
		return a
	}
	if a == nil || *b < *a {
		return b
	}
	return a
}
