package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

// view is a page as the site shows it. It holds the parsed YAML front matter
// mapping (without title and the Hugo-only weight), its title from the front
// matter or the first "# " heading, and its body without that heading, since
// the site prints the title.
type view struct {
	front       *yaml.Node
	frontErr    error
	title       string
	description string
	body        string
}

// effectiveDescription returns the page's authored front-matter description
// when present, falling back to describe(v.body) so HTML front matter and
// llms.txt always report the same description.
func (v view) effectiveDescription() string {
	if v.description != "" {
		return v.description
	}
	return describe(v.body)
}

// viewOf splits a page's Markdown into its view, parsing any YAML front matter
// once through yaml.Node so comments, escaping and block scalars work cleanly.
func viewOf(md string) view {
	var v view
	if rest, ok := strings.CutPrefix(md, "---\n"); ok {
		if afterEmpty, empty := strings.CutPrefix(rest, "---\n"); empty {
			md = afterEmpty
		} else if end := strings.Index(rest, "\n---\n"); end >= 0 {
			raw := rest[:end]
			md = rest[end+5:]
			parseFrontMatter(&v, raw)
		}
	}
	title, body := splitTitle(md)
	if v.title == "" {
		v.title = title
	}
	v.body = body
	return v
}

func parseFrontMatter(v *view, raw string) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw+"\n"), &doc); err != nil {
		v.frontErr = fmt.Errorf("parse front matter: %w. Try: fix the YAML syntax between --- delimiters", err)
		return
	}
	if len(doc.Content) == 0 {
		return
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		v.frontErr = errors.New("front matter must be a YAML mapping. Try: write front matter as key: value lines")
		return
	}
	if titleNode := yamlValueNode(root, "title"); titleNode != nil {
		if titleNode.Kind != yaml.ScalarNode {
			v.frontErr = errors.New("front matter title must be a string. Try: set title to a single string value")
			return
		}
		if titleNode.Tag != "!!null" {
			v.title = titleNode.Value
		}
	}
	if descNode := yamlValueNode(root, "description"); descNode != nil {
		if descNode.Kind != yaml.ScalarNode {
			v.frontErr = errors.New("front matter description must be a string. Try: set description to a single string value")
			return
		}
		if descNode.Tag != "!!null" {
			v.description = strings.Join(strings.Fields(descNode.Value), " ")
		}
	}
	deleteYAMLKey(root, "title")
	deleteYAMLKey(root, "weight")
	v.front = root
}

// withFrontMatter gives a page the front matter the site needs: its title,
// a description from its first paragraph (unless already authored), where its
// source is, where to suggest a change (unless the page is generated or
// already authored), and a link to its Markdown copy in its head. Existing
// YAML keys are merged via yaml.Node so no key is ever emitted twice.
func withFrontMatter(v view, p page, repo string) (string, error) {
	if v.frontErr != nil {
		return "", fmt.Errorf("%s: %w", p.src, v.frontErr)
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if v.front != nil {
		cp := *v.front
		cp.Content = append([]*yaml.Node(nil), v.front.Content...)
		root = &cp
	}
	deleteYAMLKey(root, "weight")
	if v.title != "" {
		deleteYAMLKey(root, "title")
		prependYAMLKey(root, "title", doubleQuotedYAML(v.title))
	}
	if !hasYAMLKey(root, "description") {
		if d := v.effectiveDescription(); d != "" {
			setYAMLKey(root, "description", doubleQuotedYAML(d))
		}
	}
	setYAMLKey(root, "srcPath", doubleQuotedYAML(p.src))
	generated := strings.HasPrefix(p.src, "docs/reference/") && p.src != "docs/reference/README.md" || p.src == "docs/project/README.md"
	if generated {
		setYAMLKey(root, "editUrl", boolYAML(false))
		setYAMLKey(root, "generated", boolYAML(true))
	} else if !hasYAMLKey(root, "editUrl") {
		setYAMLKey(root, "editUrl", doubleQuotedYAML(repo+"/edit/main/"+p.src))
	}
	if err := mergeHeadYAML(root, p.url); err != nil {
		return "", fmt.Errorf("%s: %w", p.src, err)
	}
	var fm bytes.Buffer
	fm.WriteString("---\n")
	enc := yaml.NewEncoder(&fm)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return "", fmt.Errorf("%s: encode front matter: %w", p.src, err)
	}
	if err := enc.Close(); err != nil {
		return "", fmt.Errorf("%s: close front matter encoder: %w", p.src, err)
	}
	fm.WriteString("---\n")
	return fm.String() + strings.TrimLeft(rewriteAlerts(v.body), "\n"), nil
}

func mergeHeadYAML(root *yaml.Node, url string) error {
	headVal := yamlValueNode(root, "head")
	if headVal == nil || (headVal.Kind == yaml.ScalarNode && (headVal.Tag == "!!null" || headVal.Value == "")) {
		setYAMLKey(root, "head", alternateHeadYAML(url))
		return nil
	}
	if headVal.Kind != yaml.SequenceNode || (headVal.Style == yaml.FlowStyle && len(headVal.Content) > 0) {
		return errors.New("its head front matter is not a block list. Try: write head as a list of items, one \"- tag:\" each")
	}
	seq := *headVal
	seq.Style = 0
	seq.Content = append(append([]*yaml.Node(nil), headVal.Content...), alternateHeadItemYAML(url))
	setYAMLKey(root, "head", &seq)
	return nil
}

func doubleQuotedYAML(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: s}
}

func boolYAML(b bool) *yaml.Node {
	v := "false"
	if b {
		v = "true"
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: v}
}

func plainYAML(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
}

func alternateHeadItemYAML(url string) *yaml.Node {
	attrs := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		plainYAML("rel"), plainYAML("alternate"),
		plainYAML("type"), plainYAML("text/markdown"),
		plainYAML("href"), doubleQuotedYAML(relURL(url, copyURL(url))),
	}}
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		plainYAML("tag"), plainYAML("link"),
		plainYAML("attrs"), attrs,
	}}
}

func alternateHeadYAML(url string) *yaml.Node {
	return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{alternateHeadItemYAML(url)}}
}

func yamlValueNode(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func hasYAMLKey(m *yaml.Node, key string) bool {
	return yamlValueNode(m, key) != nil
}

func deleteYAMLKey(m *yaml.Node, key string) {
	out := m.Content[:0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			continue
		}
		out = append(out, m.Content[i], m.Content[i+1])
	}
	m.Content = out
}

func setYAMLKey(m *yaml.Node, key string, val *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = val
			return
		}
	}
	m.Content = append(m.Content, plainYAML(key), val)
}

func prependYAMLKey(m *yaml.Node, key string, val *yaml.Node) {
	m.Content = append([]*yaml.Node{plainYAML(key), val}, m.Content...)
}
