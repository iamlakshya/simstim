package schema

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"

	pub "github.com/iamlakshya/simstim/schema"
)

// BreakingChange describes one backwards-incompatible change between a stored
// baseline schema and the current schema registry.
type BreakingChange struct {
	Schema  string
	Version int
	Path    string
	Rule    string
	Detail  string
}

// String formats a single breaking change for CLI and CI logs.
func (b BreakingChange) String() string {
	return fmt.Sprintf("%s (v%d) %s [%s]: %s", b.Schema, b.Version, b.Path, b.Rule, b.Detail)
}

// CheckCompatibility reports every backwards-incompatible change between
// baseline and current for all schemas marked stable in baseline (decision 0068).
// Experimental baseline schemas may change without failing the check.
func CheckCompatibility(baseline, current *Baseline) []BreakingChange {
	if baseline == nil || current == nil {
		return nil
	}
	curEntries := make(map[SchemaKey]BaselineEntry, len(current.Manifest.Schemas))
	for _, e := range current.Manifest.Schemas {
		curEntries[SchemaKey{Name: e.Name, Version: e.Version}] = e
	}
	var findings []BreakingChange
	for _, baseEntry := range baseline.Manifest.Schemas {
		if baseEntry.Tier != TierStable {
			continue
		}
		key := SchemaKey{Name: baseEntry.Name, Version: baseEntry.Version}
		curEntry, ok := curEntries[key]
		if !ok {
			findings = append(findings, BreakingChange{
				Schema: baseEntry.Name, Version: baseEntry.Version, Path: baseEntry.Name,
				Rule: "schema_removed", Detail: "stable schema was removed from the registry",
			})
			continue
		}
		if curEntry.Tier != TierStable {
			findings = append(findings, BreakingChange{
				Schema: baseEntry.Name, Version: baseEntry.Version, Path: baseEntry.Name,
				Rule:   "tier_downgraded",
				Detail: fmt.Sprintf("stability tier changed from %q to %q", baseEntry.Tier, curEntry.Tier),
			})
		}
		if curEntry.TopLevel != baseEntry.TopLevel {
			findings = append(findings, BreakingChange{
				Schema: baseEntry.Name, Version: baseEntry.Version, Path: baseEntry.Name,
				Rule:   "top_level_changed",
				Detail: fmt.Sprintf("top-level shape changed from %q to %q", baseEntry.TopLevel, curEntry.TopLevel),
			})
		}
		c := &schemaComparator{
			name:    baseEntry.Name,
			version: baseEntry.Version,
			oldRoot: baseline.Schemas[key],
			newRoot: current.Schemas[key],
			visited: map[refPair]bool{},
		}
		c.compare(baseEntry.Name, c.oldRoot, c.newRoot)
		findings = append(findings, c.findings...)
	}
	return findings
}

type refPair struct {
	oldRef string
	newRef string
}

type schemaComparator struct {
	name     string
	version  int
	oldRoot  *jsonschema.Schema
	newRoot  *jsonschema.Schema
	visited  map[refPair]bool
	findings []BreakingChange
}

func (c *schemaComparator) add(path, rule, detail string) {
	c.findings = append(c.findings, BreakingChange{
		Schema: c.name, Version: c.version, Path: path, Rule: rule, Detail: detail,
	})
}

func (c *schemaComparator) compare(path string, oldNode, newNode *jsonschema.Schema) {
	oldRef, oldResolved, oldUnresolved := resolveRef(c.oldRoot, oldNode)
	newRef, newResolved, newUnresolved := resolveRef(c.newRoot, newNode)
	if oldUnresolved != "" {
		c.add(path, "ref_unresolved", fmt.Sprintf("baseline $ref %q could not be resolved", oldUnresolved))
	}
	if newUnresolved != "" {
		c.add(path, "ref_unresolved", fmt.Sprintf("current $ref %q could not be resolved", newUnresolved))
	}
	if oldUnresolved != "" || newUnresolved != "" {
		return
	}
	if oldRef != "" || newRef != "" {
		pair := refPair{oldRef: oldRef, newRef: newRef}
		if c.visited[pair] {
			return
		}
		c.visited[pair] = true
		defer delete(c.visited, pair)
	}
	if oldResolved == nil && newResolved == nil {
		return
	}
	if oldResolved == nil || newResolved == nil {
		c.add(path, "type_changed", "schema definition was added or removed where previously unset")
		return
	}
	c.compareScalarRules(path, oldResolved, newResolved)
	c.compareBounds(path, oldResolved, newResolved)
	c.compareProperties(path, oldResolved, newResolved)
	c.compareItems(path, oldResolved, newResolved)
	c.compareAdditionalProperties(path, oldResolved, newResolved)
	c.compareCombinators(path, oldResolved, newResolved)
}

func (c *schemaComparator) compareScalarRules(path string, oldNode, newNode *jsonschema.Schema) {
	oldTypes := effectiveTypes(oldNode)
	newTypes := effectiveTypes(newNode)
	if !slices.Equal(oldTypes, newTypes) {
		c.add(path, "type_changed", fmt.Sprintf("type changed from %s to %s", formatTypes(oldTypes), formatTypes(newTypes)))
	}
	if !equalConst(oldNode.Const, newNode.Const) {
		c.add(path, "const_changed", fmt.Sprintf("const changed from %s to %s", formatConst(oldNode.Const), formatConst(newNode.Const)))
	}
	if oldNode.Format != newNode.Format {
		c.add(path, "format_changed", fmt.Sprintf("format changed from %q to %q", oldNode.Format, newNode.Format))
	}
	c.compareEnum(path, oldNode.Enum, newNode.Enum)
}

func (c *schemaComparator) compareEnum(path string, oldEnum, newEnum []any) {
	if len(oldEnum) == 0 && len(newEnum) > 0 {
		c.add(path, "enum_narrowed", "enum constraint was introduced where any value was previously allowed")
		return
	}
	if len(oldEnum) == 0 || len(newEnum) == 0 {
		return
	}
	newSet := make(map[string]bool, len(newEnum))
	for _, v := range newEnum {
		newSet[canonicalJSON(v)] = true
	}
	for _, v := range oldEnum {
		enc := canonicalJSON(v)
		if !newSet[enc] {
			c.add(path, "enum_narrowed", fmt.Sprintf("enum value %s was removed", enc))
		}
	}
}

func (c *schemaComparator) compareBounds(path string, oldNode, newNode *jsonschema.Schema) {
	c.checkMinFloat(path, "minimum", oldNode.Minimum, newNode.Minimum)
	c.checkMinFloat(path, "exclusiveMinimum", oldNode.ExclusiveMinimum, newNode.ExclusiveMinimum)
	c.checkMaxFloat(path, "maximum", oldNode.Maximum, newNode.Maximum)
	c.checkMaxFloat(path, "exclusiveMaximum", oldNode.ExclusiveMaximum, newNode.ExclusiveMaximum)
	c.checkMinInt(path, "minLength", oldNode.MinLength, newNode.MinLength)
	c.checkMaxInt(path, "maxLength", oldNode.MaxLength, newNode.MaxLength)
	c.checkMinInt(path, "minItems", oldNode.MinItems, newNode.MinItems)
	c.checkMaxInt(path, "maxItems", oldNode.MaxItems, newNode.MaxItems)
	c.checkMinInt(path, "minProperties", oldNode.MinProperties, newNode.MinProperties)
	c.checkMaxInt(path, "maxProperties", oldNode.MaxProperties, newNode.MaxProperties)
	if !oldNode.UniqueItems && newNode.UniqueItems {
		c.add(path, "constraint_narrowed", "uniqueItems changed from false to true")
	}
	if newNode.Pattern != "" && newNode.Pattern != oldNode.Pattern {
		c.add(path, "constraint_narrowed", fmt.Sprintf("pattern changed from %q to %q", oldNode.Pattern, newNode.Pattern))
	}
	if newNode.MultipleOf != nil && (oldNode.MultipleOf == nil || *newNode.MultipleOf != *oldNode.MultipleOf) {
		c.add(path, "constraint_narrowed", fmt.Sprintf("multipleOf tightened from %s to %v", formatOptFloat(oldNode.MultipleOf), *newNode.MultipleOf))
	}
}

func (c *schemaComparator) checkMinFloat(path, keyword string, oldVal, newVal *float64) {
	if newVal == nil {
		return
	}
	if oldVal == nil || *newVal > *oldVal {
		c.add(path, "constraint_narrowed", fmt.Sprintf("%s tightened from %s to %v", keyword, formatOptFloat(oldVal), *newVal))
	}
}

func (c *schemaComparator) checkMaxFloat(path, keyword string, oldVal, newVal *float64) {
	if newVal == nil {
		return
	}
	if oldVal == nil || *newVal < *oldVal {
		c.add(path, "constraint_narrowed", fmt.Sprintf("%s tightened from %s to %v", keyword, formatOptFloat(oldVal), *newVal))
	}
}

func (c *schemaComparator) checkMinInt(path, keyword string, oldVal, newVal *int) {
	if newVal == nil {
		return
	}
	if oldVal == nil || *newVal > *oldVal {
		c.add(path, "constraint_narrowed", fmt.Sprintf("%s tightened from %s to %d", keyword, formatOptInt(oldVal), *newVal))
	}
}

func (c *schemaComparator) checkMaxInt(path, keyword string, oldVal, newVal *int) {
	if newVal == nil {
		return
	}
	if oldVal == nil || *newVal < *oldVal {
		c.add(path, "constraint_narrowed", fmt.Sprintf("%s tightened from %s to %d", keyword, formatOptInt(oldVal), *newVal))
	}
}

func (c *schemaComparator) compareProperties(path string, oldNode, newNode *jsonschema.Schema) {
	oldReq := toStringSet(oldNode.Required)
	newReq := toStringSet(newNode.Required)

	oldKeys := sortedKeys(oldNode.Properties)
	for _, k := range oldKeys {
		propPath := path + "." + k
		newProp, ok := newNode.Properties[k]
		if !ok {
			c.add(propPath, "property_removed", "property was removed or renamed")
			continue
		}
		if oldReq[k] && !newReq[k] {
			c.add(propPath, "property_required_removed", "required property became optional")
		}
		if !oldReq[k] && newReq[k] {
			c.add(propPath, "property_required_added", "optional property became required")
		}
		c.compare(propPath, oldNode.Properties[k], newProp)
	}

	newKeys := sortedKeys(newNode.Properties)
	for _, k := range newKeys {
		if _, existed := oldNode.Properties[k]; existed {
			continue
		}
		if newReq[k] {
			c.add(path+"."+k, "property_required_added", "new property is required; mark it optional or bump the schema version")
		}
	}
}

func (c *schemaComparator) compareItems(path string, oldNode, newNode *jsonschema.Schema) {
	if oldNode.Items == nil && newNode.Items == nil {
		return
	}
	if oldNode.Items == nil || newNode.Items == nil {
		c.add(path+"[]", "items_changed", "array items schema was added or removed")
		return
	}
	c.compare(path+"[]", oldNode.Items, newNode.Items)
}

func (c *schemaComparator) compareAdditionalProperties(path string, oldNode, newNode *jsonschema.Schema) {
	oldFalse := pub.IsFalseSchema(oldNode.AdditionalProperties)
	newFalse := pub.IsFalseSchema(newNode.AdditionalProperties)
	if oldFalse {
		// Opening a previously closed object is additive.
		if !newFalse && newNode.AdditionalProperties != nil {
			c.add(path+".*", "additional_properties_changed", "additionalProperties changed from closed to a typed map")
		}
		return
	}
	if newFalse {
		c.add(path+".*", "additional_properties_restricted", "additionalProperties became false (breaks additive evolution)")
		return
	}
	if oldNode.AdditionalProperties == nil && newNode.AdditionalProperties != nil {
		c.add(path+".*", "additional_properties_restricted", "open object was restricted to typed additionalProperties")
		return
	}
	if oldNode.AdditionalProperties != nil && newNode.AdditionalProperties == nil {
		c.add(path+".*", "additional_properties_changed", "map value schema was removed")
		return
	}
	if oldNode.AdditionalProperties != nil {
		c.compare(path+".*", oldNode.AdditionalProperties, newNode.AdditionalProperties)
	}
}

func (c *schemaComparator) compareCombinators(path string, oldNode, newNode *jsonschema.Schema) {
	for _, prop := range sortedKeys(newNode.DependentRequired) {
		oldDeps := toStringSet(oldNode.DependentRequired[prop])
		for _, dep := range newNode.DependentRequired[prop] {
			if !oldDeps[dep] {
				c.add(path+"."+prop, "constraint_narrowed", fmt.Sprintf("dependentRequired added requirement %q", dep))
			}
		}
	}
	if newNode.PropertyNames != nil {
		if oldNode.PropertyNames == nil {
			c.add(path+".<propertyNames>", "constraint_narrowed", "propertyNames constraint was added")
		} else {
			c.compare(path+".<propertyNames>", oldNode.PropertyNames, newNode.PropertyNames)
		}
	}
	if len(oldNode.PrefixItems) != len(newNode.PrefixItems) {
		c.add(path+"[]", "prefix_items_changed", fmt.Sprintf("prefixItems length changed from %d to %d", len(oldNode.PrefixItems), len(newNode.PrefixItems)))
	}
	for i := 0; i < min(len(oldNode.PrefixItems), len(newNode.PrefixItems)); i++ {
		c.compare(fmt.Sprintf("%s[%d]", path, i), oldNode.PrefixItems[i], newNode.PrefixItems[i])
	}
	oldFalse := pub.IsFalseSchema(oldNode)
	newFalse := pub.IsFalseSchema(newNode)
	if oldFalse != newFalse {
		c.add(path, "combinator_changed", "boolean false schema changed")
	} else if !oldFalse && newNode.Not != nil && (oldNode.Not == nil || canonicalJSON(oldNode.Not) != canonicalJSON(newNode.Not)) {
		c.add(path, "combinator_changed", "not constraint was added or changed")
	}
	c.compareBranchList(path, "allOf", oldNode.AllOf, newNode.AllOf, false)
	c.compareBranchList(path, "anyOf", oldNode.AnyOf, newNode.AnyOf, true)
	c.compareBranchList(path, "oneOf", oldNode.OneOf, newNode.OneOf, false)
}

func (c *schemaComparator) compareBranchList(path, kw string, oldList, newList []*jsonschema.Schema, allowGrow bool) {
	if len(oldList) == 0 && len(newList) == 0 {
		return
	}
	if len(oldList) == 0 {
		c.add(path, "combinator_changed", kw+" constraint was introduced")
		return
	}
	if len(newList) < len(oldList) || (!allowGrow && len(newList) > len(oldList)) {
		c.add(path, "combinator_changed", fmt.Sprintf("%s branch count changed from %d to %d", kw, len(oldList), len(newList)))
		return
	}
	for i := range oldList {
		c.compare(fmt.Sprintf("%s.%s[%d]", path, kw, i), oldList[i], newList[i])
	}
}

var jsonPointerReplacer = strings.NewReplacer("~1", "/", "~0", "~")

func resolveRef(root, node *jsonschema.Schema) (string, *jsonschema.Schema, string) {
	seen := map[string]bool{}
	var lastRef string
	cur := node
	for cur != nil && cur.Ref != "" {
		if seen[cur.Ref] {
			break
		}
		seen[cur.Ref] = true
		lastRef = cur.Ref
		target := lookupLocalRef(root, cur.Ref)
		if target == nil {
			return lastRef, nil, cur.Ref
		}
		cur = target
	}
	return lastRef, cur, ""
}

func lookupLocalRef(root *jsonschema.Schema, ref string) *jsonschema.Schema {
	if root == nil {
		return nil
	}
	if name, ok := strings.CutPrefix(ref, "#/$defs/"); ok {
		return root.Defs[jsonPointerReplacer.Replace(name)]
	}
	if name, ok := strings.CutPrefix(ref, "#/definitions/"); ok {
		return root.Definitions[jsonPointerReplacer.Replace(name)]
	}
	return nil
}

func effectiveTypes(s *jsonschema.Schema) []string {
	if s == nil {
		return nil
	}
	if s.Type != "" {
		return []string{s.Type}
	}
	if len(s.Types) == 0 {
		return nil
	}
	out := slices.Clone(s.Types)
	slices.Sort(out)
	return out
}

func formatTypes(types []string) string {
	if len(types) == 0 {
		return "any"
	}
	return strings.Join(types, "|")
}

func equalConst(a, b *any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return canonicalJSON(*a) == canonicalJSON(*b)
}

func formatConst(v *any) string {
	if v == nil {
		return "<none>"
	}
	return canonicalJSON(*v)
}

func canonicalJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(raw)
}

func formatOptFloat(v *float64) string {
	if v == nil {
		return "<none>"
	}
	return fmt.Sprintf("%v", *v)
}

func formatOptInt(v *int) string {
	if v == nil {
		return "<none>"
	}
	return strconv.Itoa(*v)
}

func toStringSet(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, item := range items {
		out[item] = true
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
