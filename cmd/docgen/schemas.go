package main

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/schema"
)

// schemasPage lists every public JSON output shape, its stability tier and its
// top-level properties from internal/schema.
func schemasPage() ([]byte, error) {
	var b strings.Builder
	b.WriteString(header("Schemas", "7"))
	fmt.Fprintf(&b, "Every `--json` command and JSON exec contract (provider-script jobs and alert events) uses a typed shape described by a Draft 2020-12 JSON Schema. Run `%s api schema` to list them or `%s api schema <schema>` to print one JSON Schema document. [Scripting](../how-to/scripting.md) covers the stream and exit-code rules, [decision 0068](../contributing/decisions/0068-api-stability-tiers.md) states the compatibility promise for each tier, and `just check-schemas` checks every stable schema against the stored baseline in `internal/schema/baseline/`.\n\n", brand.Name, brand.Name)

	b.WriteString("| Schema | Version | Tier | Shape | Commands | Summary |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	reg := schema.Registry()
	for _, e := range reg {
		cmds := make([]string, len(e.Commands))
		for i, c := range e.Commands {
			cmds[i] = "`" + c + "`"
		}
		fmt.Fprintf(&b, "| [`%s`](#%s) | `v%d` | `%s` | %s | %s | %s |\n",
			e.Name, anchorOf(e.Name), e.Version, e.Tier, codeCell(e.TopLevel),
			strings.Join(cmds, ", "), cell(e.Summary))
	}

	for _, e := range reg {
		s, err := schema.Generate(e.Name)
		if err != nil {
			return nil, fmt.Errorf("generate %s for docs: %w", e.Name, err)
		}
		fmt.Fprintf(&b, "\n## `%s`\n\n", e.Name)
		fmt.Fprintf(&b, "%s\n\n", e.Summary)
		fmt.Fprintf(&b, "- **Schema ID:** `%s`\n", e.ID())
		fmt.Fprintf(&b, "- **Version:** `v%d` (`%s`)\n", e.Version, e.Tier)
		fmt.Fprintf(&b, "- **Top-level shape:** `%s`\n", e.TopLevel)
		cmds := make([]string, len(e.Commands))
		for i, c := range e.Commands {
			cmds[i] = "`" + c + "`"
		}
		fmt.Fprintf(&b, "- **Commands:** %s\n", strings.Join(cmds, ", "))
		fmt.Fprintf(&b, "- **Inspect:** `%s api schema %s`\n\n", brand.Name, e.Name)

		if len(s.Properties) == 0 {
			continue
		}
		writeSchemaProperties(&b, s)
		switch e.Name {
		case "policy_log":
			if det := s.Properties["detail"]; det != nil && len(det.Properties) > 0 {
				fmt.Fprintf(&b, "\n### `policy_log.detail`\n\nStructured fields inside `policy_log.detail` by door. Unset fields are omitted.\n\n")
				writeSchemaProperties(&b, det)
			}
		case "provider_job":
			if host := s.Properties["host"]; host != nil && len(host.Properties) > 0 {
				fmt.Fprintf(&b, "\n### `provider_job.host`\n\nTarget host fields passed inside `provider_job.host`. `labels` is omitted when empty.\n\n")
				writeSchemaProperties(&b, host)
			}
		case "alert_event":
			if sess := s.Properties["session"]; sess != nil && len(sess.Properties) > 0 {
				fmt.Fprintf(&b, "\n### `alert_event.session`\n\nSession fields nested inside `alert_event.session`.\n\n")
				writeSchemaProperties(&b, sess)
			}
		}
	}
	return []byte(b.String()), nil
}

func writeSchemaProperties(b *strings.Builder, s *jsonschema.Schema) {
	req := map[string]bool{}
	for _, r := range s.Required {
		req[r] = true
	}
	names := make([]string, 0, len(s.Properties))
	for k := range s.Properties {
		names = append(names, k)
	}
	sort.Strings(names)
	// Keep "v" first in every property table.
	if idx := slices.Index(names, "v"); idx > 0 {
		names = append([]string{"v"}, append(names[:idx], names[idx+1:]...)...)
	}
	b.WriteString("| Property | Type | Required | Description |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, k := range names {
		p := s.Properties[k]
		required := "no"
		if req[k] {
			required = "yes"
		}
		fmt.Fprintf(b, "| `%s` | %s | %s | %s |\n", k, codeCell(schemaTypeLabel(p)), required, cell(p.Description))
	}
}

func schemaTypeLabel(s *jsonschema.Schema) string {
	if s == nil {
		return "any"
	}
	if s.Const != nil {
		return fmt.Sprintf("const %v", *s.Const)
	}
	if s.Type == "array" && s.Items != nil {
		return "array<" + schemaTypeLabel(s.Items) + ">"
	}
	if s.Type == "object" && s.AdditionalProperties != nil && len(s.Properties) == 0 {
		return "map<string," + schemaTypeLabel(s.AdditionalProperties) + ">"
	}
	if s.Type != "" {
		if s.Format != "" {
			return s.Type + " (" + s.Format + ")"
		}
		return s.Type
	}
	if len(s.Types) > 0 {
		return strings.Join(s.Types, "|")
	}
	return "any"
}

func codeCell(s string) string {
	return "`" + strings.ReplaceAll(s, "|", "\\|") + "`"
}

func anchorOf(name string) string {
	return strings.ToLower(name)
}
