package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

// The page of a command with an old form lists it under "Old names", with
// its end (docs/contributing/cli-spec.md 3.1, rule 7).
func TestPagesListOldNames(t *testing.T) {
	r := root()
	ls, _, err := r.Find([]string{"host", "ls"})
	if err != nil {
		t.Fatal(err)
	}
	page := commandPage(ls)
	if !strings.Contains(page, "## Old names") || !strings.Contains(page, `the Go keys of "host ls --json"`) || !strings.Contains(page, "v0.4.0 and ") {
		t.Errorf("the host ls page lacks its old names:\n%s", page)
	}
	add, _, _ := r.Find([]string{"host", "add"})
	if strings.Contains(commandPage(add), "## Old names") {
		t.Error("host add lists old names it does not have")
	}
}

func TestPageName(t *testing.T) {
	for in, want := range map[string]string{
		brand.Name:                  "_index.md",
		brand.Name + " host":        "host.md",
		brand.Name + " host add":    "host_add.md",
		brand.Name + " config path": "config_path.md",
	} {
		if got := pageName(in); got != want {
			t.Errorf("pageName(%q) = %q, want %q", in, got, want)
		}
	}
}

// The generator writes every page, leaves no page of a removed command, and
// gives the same bytes on a second run.
func TestRunIsStable(t *testing.T) {
	t.Chdir("../..")
	dir := t.TempDir()
	stale := filepath.Join(dir, "cli", "gone.md")
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	man, comp := filepath.Join(dir, "man"), filepath.Join(dir, "comp")
	if err := run(dir, man, comp); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Error("the page of a removed command was kept")
	}
	first := snapshot(t, dir)
	if err := run(dir, "", ""); err != nil {
		t.Fatal(err)
	}
	if second := snapshot(t, dir); second != first {
		t.Error("a second run changed the pages")
	}
	for _, f := range []string{"config.md", "keymap.md", "agents.md", "exit-codes.md", "concepts.md", "cli/_index.md", "cli/host_add.md"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil || !strings.Contains(string(b), "Do not edit by hand") {
			t.Errorf("%s: missing or not marked generated", f)
		}
	}
	// Every command's page has an example (docs/contributing/cli-spec.md
	// 8.2), and the index groups the commands as the root help does.
	cli, _ := filepath.Glob(filepath.Join(dir, "cli", "*.md"))
	for _, f := range cli {
		if b, _ := os.ReadFile(f); !strings.Contains(string(b), "\n## Examples\n\n```sh\n") {
			t.Errorf("%s has no example", filepath.Base(f))
		}
	}
	index, _ := os.ReadFile(filepath.Join(dir, "cli", "_index.md"))
	at := 0
	for _, h := range []string{"## Sessions\n", "## Hosts\n", "## Agents\n", "## Setup and help\n", "## Help topics\n", "](../concepts.md)", "](../exit-codes.md)"} {
		i := strings.Index(string(index[at:]), h)
		if i < 0 {
			t.Fatalf("the index has no %q after byte %d:\n%s", h, at, index)
		}
		at += i
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "cli", "attach.md")); !strings.Contains(string(b), "\n**Aliases:** `a`\n") {
		t.Errorf("attach.md does not show its alias:\n%s", b)
	}
	// The index and the root's man page say what the command does alone,
	// as the root help's usage line does.
	if !strings.Contains(string(index), "With no command, "+brand.Name+" opens the launcher") {
		t.Errorf("the index does not say that the command alone opens the launcher:\n%s", index)
	}
	if b, _ := os.ReadFile(filepath.Join(man, brand.Name+".1")); !strings.Contains(string(b), "opens the launcher") {
		t.Errorf("the root's man page does not say that the command alone opens the launcher:\n%s", b)
	}
	if m, _ := filepath.Glob(filepath.Join(man, "*.1")); len(m) < 10 {
		t.Errorf("%d man pages", len(m))
	}
	if c, _ := filepath.Glob(filepath.Join(comp, "*")); len(c) != 4 {
		t.Errorf("%d completion scripts, want 4", len(c))
	}
}

func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(p, ".md") {
			c, _ := os.ReadFile(p)
			b.WriteString(p + "\n" + string(c))
		}
		return nil
	})
	return b.String()
}

// The site hosts every page in docs/ and the community files at the root,
// maps each one's path in the repository to its page, and rewrites the
// links between them, so they stay on the site under any base.
func TestSitePages(t *testing.T) {
	if _, err := os.Stat("go.mod"); err != nil {
		t.Chdir("../..")
	}
	out := filepath.Join(t.TempDir(), "src")
	if err := sitePages("docs", out, "https://github.com/o/r", "https://docs.example.org/dev/"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "generated", "pages.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pages map[string]string
	if err := json.Unmarshal(b, &pages); err != nil {
		t.Fatal(err)
	}
	for src, want := range map[string]string{
		"README.md":                      "/",
		"docs/README.md":                 "/docs/",
		"docs/how-to/README.md":          "/how-to/",
		"docs/how-to":                    "/how-to/",
		"docs/how-to/install.md":         "/how-to/install/",
		"docs/reference/_index.md":       "/reference/",
		"docs/reference/cli/host_add.md": "/reference/cli/host_add/",
		"CHANGELOG.md":                   "/project/changelog/",
		"CONTRIBUTING.md":                "/project/contributing/",
		"examples/providers/README.md":   "/reference/provider-scripts/",
	} {
		if got := pages[src]; got != want {
			t.Errorf("pages[%q] = %q, want %q", src, got, want)
		}
	}
	for _, f := range []string{"content/docs/docs.md", "content/docs/how-to/index.md", "content/docs/project/index.md", "content/docs/project/changelog.md", "generated/brand.json", "generated/agents.json", "generated/sidebar.json", "../public/images/sessions.svg"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	sb, err := os.ReadFile(filepath.Join(out, "generated", "sidebar.json"))
	if err != nil {
		t.Fatal(err)
	}
	var nav []tab
	if err := json.Unmarshal(sb, &nav); err != nil {
		t.Fatal(err)
	}
	if len(nav) < 2 || nav[0].Label != "Docs" || nav[1].Label != "Reference" {
		t.Fatalf("tabs order = %+v, want Docs then Reference", nav)
	}
	var docLabels []string
	for _, it := range nav[0].Items {
		docLabels = append(docLabels, it.Label)
		if it.Label == "Guides" {
			if len(it.Items) == 0 {
				t.Fatal("Guides group has no task subgroups")
			}
			for _, sub := range it.Items {
				if !sub.Collapsed {
					t.Errorf("Guides subgroup %q is expanded by default, want collapsed", sub.Label)
				}
			}
		}
	}
	if got, want := strings.Join(docLabels, ","), "Overview,Get started,Guides,Concepts,Help"; got != want {
		t.Errorf("Docs sidebar order = %q, want %q", got, want)
	}
	installPage, _ := os.ReadFile(filepath.Join(out, "content", "docs", "how-to", "install.md"))
	for _, want := range []string{"srcPath: \"docs/how-to/install.md\"\n", "editUrl: \"https://github.com/o/r/edit/main/docs/how-to/install.md\"\n", "](../../contributing/releasing/#checking-a-release)"} {
		if !strings.Contains(string(installPage), want) {
			t.Errorf("install.md has no %q:\n%.400s", want, installPage)
		}
	}
	editorsSite, err := os.ReadFile(filepath.Join(out, "content", "docs", "how-to", "editors.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(editorsSite), ":::caution[Warning]\n") || !strings.Contains(string(editorsSite), "](../copy-files/)") || strings.Contains(string(editorsSite), "[!WARNING]") {
		t.Errorf("editors.md site page did not convert GitHub warning alert to Starlight aside:\n%s", editorsSite)
	}
	editorsCopy, err := os.ReadFile(filepath.Join(out, "..", "public", "how-to", "editors.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(editorsCopy), "> [!WARNING]\n") || strings.Contains(string(editorsCopy), ":::caution") {
		t.Errorf("editors.md Markdown copy should keep plain GitHub alert syntax:\n%s", editorsCopy)
	}

	t.Run("GitHub alert blockquotes convert to Starlight asides", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			in   string
			want string
		}{
			{
				name: "all five alert kinds and case insensitivity",
				in: strings.Join([]string{
					"> [!NOTE]",
					"> First note.",
					"",
					"> [!tip]",
					"> Helpful tip.",
					"",
					"> [!IMPORTANT]",
					"> Key fact.",
					"",
					"> [!WARNING]",
					"> Watch out.",
					"",
					"> [!CAUTION]",
					"> High risk.",
					"",
				}, "\n"),
				want: strings.Join([]string{
					":::note",
					"First note.",
					":::",
					"",
					":::tip",
					"Helpful tip.",
					":::",
					"",
					":::note[Important]",
					"Key fact.",
					":::",
					"",
					":::caution[Warning]",
					"Watch out.",
					":::",
					"",
					":::danger[Caution]",
					"High risk.",
					":::",
					"",
				}, "\n"),
			},
			{
				name: "multi-paragraph body and fenced code inside alert",
				in:   "> [!TIP]\n>\n> First paragraph.\n>\n> ```sh\n> echo hi\n> ```\n",
				want: ":::tip\nFirst paragraph.\n\n```sh\necho hi\n```\n:::\n",
			},
			{
				name: "inner colon fence widens outer directive fence",
				in:   "> [!NOTE]\n> Literal colons:\n>\n> :::\n> inner\n> :::\n",
				want: "::::note\nLiteral colons:\n\n:::\ninner\n:::\n::::\n",
			},
			{
				name: "leaves fenced code, nested quotes, empty markers and non-alerts untouched",
				in: strings.Join([]string{
					"```md",
					"> [!NOTE]",
					"> Inside code fence.",
					"```",
					"",
					">> [!NOTE]",
					">> Nested quote.",
					"",
					"> [!NOTE] trailing text",
					"> Not an alert.",
					"",
					"> [!UNKNOWN]",
					"> Unknown kind.",
					"",
					"> [!NOTE]",
					"",
					"> Plain quote.",
					"",
				}, "\n"),
				want: strings.Join([]string{
					"```md",
					"> [!NOTE]",
					"> Inside code fence.",
					"```",
					"",
					">> [!NOTE]",
					">> Nested quote.",
					"",
					"> [!NOTE] trailing text",
					"> Not an alert.",
					"",
					"> [!UNKNOWN]",
					"> Unknown kind.",
					"",
					"> [!NOTE]",
					"",
					"> Plain quote.",
					"",
				}, "\n"),
			},
		} {
			if got := rewriteAlerts(tc.in); got != tc.want {
				t.Errorf("%s:\ngot:\n%s\nwant:\n%s", tc.name, got, tc.want)
			}
		}

		// A leading multi-paragraph alert must not become the page description.
		src := "# Example\n\n> [!WARNING]\n> First warning paragraph.\n>\n> Second warning paragraph.\n\nReal intro paragraph.\n"
		v := viewOf(src)
		if got := v.effectiveDescription(); got != "Real intro paragraph." {
			t.Fatalf("effectiveDescription with leading alert = %q, want %q", got, "Real intro paragraph.")
		}
		rendered, err := withFrontMatter(v, page{src: "docs/how-to/x.md", url: "/how-to/x/"}, "https://github.com/o/r")
		if err != nil {
			t.Fatalf("withFrontMatter: %v", err)
		}
		if !strings.Contains(rendered, `description: "Real intro paragraph."`) || !strings.Contains(rendered, ":::caution[Warning]\nFirst warning paragraph.\n\nSecond warning paragraph.\n:::\n") {
			t.Errorf("withFrontMatter with leading alert:\n%s", rendered)
		}
	})
}

func TestCheckSidebarRejectsUnlistedPage(t *testing.T) {
	pages := map[string]string{
		"README.md":                "/",
		"docs/README.md":           "/docs/",
		"docs/tutorials/new.md":    "/tutorials/new/",
		"docs/tutorials/README.md": "/tutorials/",
	}
	tabs := []tab{{
		Label: "Docs", Link: "/docs/", Prefixes: []string{"/docs/", "/tutorials/"},
		Items: []item{{Label: "Overview", Slug: "docs"}},
		Links: map[string]string{"Get started": "/tutorials/"},
	}}
	err := checkSidebar(tabs, pages)
	if err == nil || !strings.Contains(err.Error(), "/tutorials/new/") || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("checkSidebar unlisted page: err %v, want /tutorials/new/ with Try: hint", err)
	}
}

func TestResolve(t *testing.T) {
	if _, err := os.Stat("go.mod"); err != nil {
		t.Chdir("../..")
	}
	pages := map[string]string{"docs/how-to/install.md": "/how-to/install/", "docs/README.md": "/docs/", "README.md": "/", "CHANGELOG.md": "/project/changelog/"}
	for _, c := range []struct{ dest, src, url, want string }{
		{"install.md#from-source", "docs/how-to/add-a-host.md", "/how-to/add-a-host/", "../install/#from-source"},
		{"../how-to/install.md", "docs/tutorials/getting-started.md", "/tutorials/getting-started/", "../../how-to/install/"},
		{"../CHANGELOG.md", "docs/README.md", "/docs/", "../project/changelog/"},
		{"../README.md", "docs/README.md", "/docs/", "../"},
		{"../images/attach.svg", "docs/how-to/install.md", "/how-to/install/", "../../images/attach.svg"},
		{"../../internal/agents", "docs/reference/agents.md", "/reference/agents/", "https://github.com/o/r/tree/main/internal/agents"},
		{"../../scripts/setup.sh", "docs/contributing/testing.md", "/contributing/testing/", "https://github.com/o/r/blob/main/scripts/setup.sh"},
		{"#top", "docs/README.md", "/docs/", "#top"},
		{"https://example.com", "docs/README.md", "/docs/", "https://example.com"},
	} {
		if got := resolve(c.dest, c.src, c.url, pages, "https://github.com/o/r"); got != c.want {
			t.Errorf("resolve(%q from %s) = %q, want %q", c.dest, c.src, got, c.want)
		}
	}
	md := "See [install](install.md) and `[not](install.md)`.\n| [`install`](install.md) | x |\n\n```sh\n[no](install.md)\n```\n\n[ref]: install.md\n"
	got := rewriteLinks(md, "docs/how-to/x.md", "/how-to/x/", pages, "https://github.com/o/r")
	want := "See [install](../install/) and `[not](install.md)`.\n| [`install`](../install/) | x |\n\n```sh\n[no](install.md)\n```\n\n[ref]: ../install/\n"
	if got != want {
		t.Errorf("rewriteLinks:\n%s\nwant:\n%s", got, want)
	}
	md = "![Holder & PTY](../images/attach.svg \"A < B\") and `![code](../images/attach.svg)`\n"
	got = rewriteLinks(md, "docs/how-to/x.md", "/how-to/x/", pages, "https://github.com/o/r")
	want = "<img src=\"../../images/attach.svg\" alt=\"Holder &amp; PTY\" title=\"A &lt; B\"> and `![code](../images/attach.svg)`\n"
	if got != want {
		t.Errorf("image URLs must be public assets, not Astro source imports:\n%s\nwant:\n%s", got, want)
	}
}

// Help text keeps its backslashes, angle brackets and web addresses in
// Markdown, and flags become code.
func TestInline(t *testing.T) {
	for in, want := range map[string]string{
		`detach with Ctrl+\); - is the last one`: `detach with Ctrl+\\); - is the last one`,
		`unless you add --add, then <host>`:      "unless you add `--add`, then &lt;host&gt;",
		"keep `ctrl+\\` as it is":                "keep `ctrl+\\` as it is",
		"(https://ntfy.sh/<topic> or yours)":     "(`https://ntfy.sh/<topic>` or yours)",
		"see https://example.com.":               "see `https://example.com`.",
	} {
		if got := inline(in); got != want {
			t.Errorf("inline(%q) = %q, want %q", in, got, want)
		}
	}
}
