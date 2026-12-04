package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v3"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestFlattenQuotesStringDefaultsAsValidTOML(t *testing.T) {
	defs := flatten(reflect.ValueOf(client.DefaultSettings()), "")
	got := defs["attach.detach_key"]
	want := "`\"ctrl+\\\\\"`"
	if got != want {
		t.Fatalf("attach.detach_key default = %s, want %s", got, want)
	}
	raw := strings.Trim(got, "`")
	var decoded struct {
		Key string `toml:"key"`
	}
	if err := toml.Unmarshal([]byte("key = "+raw+"\n"), &decoded); err != nil {
		t.Fatalf("TOML unmarshal of attach.detach_key %s failed: %v", raw, err)
	}
	if decoded.Key != `ctrl+\` {
		t.Fatalf("decoded attach.detach_key = %q, want %q", decoded.Key, `ctrl+\`)
	}

	ptrVal := `say "hi"\there`
	sample := struct {
		Direct string  `toml:"direct"`
		Ptr    *string `toml:"ptr"`
	}{Direct: ptrVal, Ptr: &ptrVal}
	flat := flatten(reflect.ValueOf(sample), "")
	for _, k := range []string{"direct", "ptr"} {
		lit := strings.Trim(flat[k], "`")
		var out struct {
			V string `toml:"v"`
		}
		if err := toml.Unmarshal([]byte("v = "+lit+"\n"), &out); err != nil {
			t.Fatalf("TOML unmarshal of %s (%s) failed: %v", k, lit, err)
		}
		if out.V != ptrVal {
			t.Fatalf("decoded %s = %q, want %q", k, out.V, ptrVal)
		}
	}
}

func TestFrontMatterYAMLCommentsBlockScalarsAndNonMappings(t *testing.T) {
	p := page{src: "docs/how-to/x.md", url: "/how-to/x/"}

	t.Run("inline comment on quoted title", func(t *testing.T) {
		in := "---\ntitle: \"Example\" # trailing comment\nweight: 3\nstatus: accepted\n---\n\nBody text.\n"
		v := viewOf(in)
		if v.frontErr != nil {
			t.Fatalf("viewOf unexpected error: %v", v.frontErr)
		}
		if v.title != "Example" {
			t.Fatalf("title = %q, want %q", v.title, "Example")
		}
		out, err := withFrontMatter(v, p, "https://github.com/o/r")
		if err != nil {
			t.Fatalf("withFrontMatter: %v", err)
		}
		fm, _, _ := strings.Cut(strings.TrimPrefix(out, "---\n"), "\n---\n")
		var m map[string]any
		if err := yaml.Unmarshal([]byte(fm+"\n"), &m); err != nil {
			t.Fatalf("invalid YAML: %v\n%s", err, fm)
		}
		if m["title"] != "Example" || m["status"] != "accepted" {
			t.Fatalf("front matter = %+v", m)
		}
		if _, hasWeight := m["weight"]; hasWeight {
			t.Fatalf("weight was not stripped: %+v", m)
		}
	})

	t.Run("folded block-scalar title", func(t *testing.T) {
		in := "---\ntitle: >-\n  Multi-line\n  title\nstatus: accepted\n---\n\nBody text.\n"
		v := viewOf(in)
		if v.frontErr != nil {
			t.Fatalf("viewOf unexpected error: %v", v.frontErr)
		}
		if v.title != "Multi-line title" {
			t.Fatalf("title = %q, want %q", v.title, "Multi-line title")
		}
		out, err := withFrontMatter(v, p, "https://github.com/o/r")
		if err != nil {
			t.Fatalf("withFrontMatter: %v", err)
		}
		fm, _, _ := strings.Cut(strings.TrimPrefix(out, "---\n"), "\n---\n")
		var m map[string]any
		if err := yaml.Unmarshal([]byte(fm+"\n"), &m); err != nil {
			t.Fatalf("invalid YAML: %v\n%s", err, fm)
		}
		if m["title"] != "Multi-line title" || m["status"] != "accepted" {
			t.Fatalf("front matter = %+v", m)
		}
	})

	t.Run("non-mapping YAML front matter fails instead of silent drop", func(t *testing.T) {
		for _, in := range []string{
			"---\n- item1\n- item2\n---\n\n# Heading\n\nBody.\n",
			"---\njust-a-scalar\n---\n\n# Heading\n\nBody.\n",
		} {
			v := viewOf(in)
			if _, err := withFrontMatter(v, p, "https://github.com/o/r"); err == nil || !strings.Contains(err.Error(), "Try:") {
				t.Errorf("non-mapping front matter %q: err = %v, want error with Try hint", in, err)
			}
		}
	})

	t.Run("flow sequence head rejected with hint", func(t *testing.T) {
		in := "---\nhead: [{tag: meta}]\n---\n\n# Heading\n\nBody.\n"
		if _, err := withFrontMatter(viewOf(in), p, "https://github.com/o/r"); err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("flow-sequence head err = %v, want error with Try hint", err)
		}
	})

	t.Run("authored description is shared by HTML front matter and llms.txt", func(t *testing.T) {
		in := "---\ntitle: \"Guide\"\ndescription: >-\n  Authored summary\n  for search and agents.\n---\n\nFirst body paragraph should not override authored description.\n"
		v := viewOf(in)
		if v.frontErr != nil {
			t.Fatalf("viewOf unexpected error: %v", v.frontErr)
		}
		const wantDesc = "Authored summary for search and agents."
		if got := v.effectiveDescription(); got != wantDesc {
			t.Fatalf("effectiveDescription = %q, want %q", got, wantDesc)
		}
		out, err := withFrontMatter(v, p, "https://github.com/o/r")
		if err != nil {
			t.Fatalf("withFrontMatter: %v", err)
		}
		fm, _, _ := strings.Cut(strings.TrimPrefix(out, "---\n"), "\n---\n")
		var m map[string]any
		if err := yaml.Unmarshal([]byte(fm+"\n"), &m); err != nil {
			t.Fatalf("invalid YAML: %v\n%s", err, fm)
		}
		if strings.TrimSpace(m["description"].(string)) != wantDesc {
			t.Fatalf("HTML front matter description = %q, want %q", m["description"], wantDesc)
		}
		pages := []page{{src: p.src, url: p.url, md: in}}
		entries := entriesOf(pages, map[string]string{p.src: p.url})
		nav := []tab{{Label: "Docs", Prefixes: []string{"/how-to/"}}}
		llms := string(llmsTxt(nav, entries, "https://docs.example.org/"))
		if !strings.Contains(llms, wantDesc) || strings.Contains(llms, "First body paragraph") {
			t.Fatalf("llms.txt did not use authored description:\n%s", llms)
		}
	})

	t.Run("non-scalar description fails with hint", func(t *testing.T) {
		in := "---\ndescription: [one, two]\n---\n\n# Heading\n\nBody.\n"
		if _, err := withFrontMatter(viewOf(in), p, "https://github.com/o/r"); err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("non-scalar description err = %v, want error with Try hint", err)
		}
	})
}

func TestRunCLIFlagsHelpAndTryHints(t *testing.T) {
	var out bytes.Buffer
	if err := runCLI([]string{"--help"}, &out); err != nil {
		t.Fatalf("--help err = %v, want nil", err)
	}
	if !strings.Contains(out.String(), "Usage: go run ./cmd/docgen") {
		t.Fatalf("--help output = %q, want usage", out.String())
	}

	out.Reset()
	if err := runCLI([]string{"--no-such-flag"}, &out); err == nil || strings.Count(err.Error(), "Try:") != 1 {
		t.Fatalf("unknown flag err = %v, want single Try: hint", err)
	}

	if err := runCLI([]string{"stray"}, &out); err == nil || strings.Count(err.Error(), "Try:") != 1 {
		t.Fatalf("stray arg err = %v, want single Try: hint", err)
	}

	// Unwritable output target must surface a Try: hint instead of a bare OS error.
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runCLI([]string{"-out", filepath.Join(blocker, "child")}, &out)
	if err == nil || strings.Count(err.Error(), "Try:") != 1 {
		t.Fatalf("unwritable -out err = %v, want single Try: hint", err)
	}
}
