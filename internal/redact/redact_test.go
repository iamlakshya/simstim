package redact

import (
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestPatternsLoadCleanly(t *testing.T) {
	pats, err := Patterns()
	if err != nil {
		t.Fatalf("Patterns: %v", err)
	}
	if len(pats) < 10 {
		t.Fatalf("loaded only %d patterns, want >= 10", len(pats))
	}
	for _, p := range pats {
		if len(p.hints) == 0 || minHintLen(p.hints) < 3 {
			t.Errorf("pattern %q expected selective literal hint (>=3 bytes), got %q", p.ID, p.hints)
		}
	}
}

func TestTokenShapesRedactsGitHubAndAnthropicKeys(t *testing.T) {
	// Built in parts so static secret scanners do not flag synthetic test fixtures.
	ghp := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	ant := "sk-ant-" + "api03-" + strings.Repeat("Ab12_cd34-", 8) + "Ab12_cd34X"
	antOAuth := "sk-ant-" + "oat01-" + strings.Repeat("xY98_zW76-", 2) + "xY98_zW76Z"
	in := "token " + ghp + " and key " + ant + " and oauth " + antOAuth

	got, n := TokenShapes([]byte(in))
	if n != 3 {
		t.Fatalf("TokenShapes count = %d, want 3; out=%q", n, got)
	}
	s := string(got)
	for _, raw := range []string{ghp, ant, antOAuth} {
		if strings.Contains(s, raw) {
			t.Errorf("raw token %q survived: %q", raw, s)
		}
	}
	for _, want := range []string{
		PlaceholderForPattern("github-pat"),
		PlaceholderForPattern("anthropic-api-key"),
		PlaceholderForPattern("anthropic-oauth-token"),
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing placeholder %q in %q", want, s)
		}
	}
	if HasTokenShape(got) {
		t.Errorf("HasTokenShape(%q) = true after redaction", got)
	}
	if !HasTokenShape([]byte(in)) {
		t.Errorf("HasTokenShape(raw) = false, want true")
	}
}

func TestValuesRedactsRawJSONAndURLEscapedForms(t *testing.T) {
	secret := `Tok+1/2=A&b<"C"`
	rules := BuildRules([]string{secret}, Placeholder)

	jsonEsc, err := json.Marshal(map[string]string{"v": secret})
	if err != nil {
		t.Fatal(err)
	}
	queryEsc := url.QueryEscape(secret)
	lowerQueryEsc := lowerPercentHex(queryEsc)
	pathEsc := url.PathEscape(secret)

	cases := []struct {
		name string
		in   string
	}{
		{"raw", "env value: " + secret},
		{"json", string(jsonEsc)},
		{"url_query_upper", "https://example.invalid/?k=" + queryEsc},
		{"url_query_lower", "https://example.invalid/?k=" + lowerQueryEsc},
		{"url_path", "https://example.invalid/p/" + pathEsc},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, n := Values([]byte(tc.in), rules)
			if n == 0 || !strings.Contains(string(out), Placeholder) {
				t.Fatalf("Values(%q) = (%q, %d), want replacement with %q", tc.in, out, n, Placeholder)
			}
			for _, leak := range []string{secret, queryEsc, lowerQueryEsc, pathEsc, "Tok+1/2"} {
				if strings.Contains(string(out), leak) {
					t.Errorf("output still contains %q: %q", leak, out)
				}
			}
		})
	}
}

func TestClearRulesZeroesNeedles(t *testing.T) {
	rules := BuildRules([]string{"dummy-secret-4242"}, Placeholder)
	if len(rules) == 0 {
		t.Fatal("expected non-empty rules")
	}
	needle := rules[0].Needle
	ClearRules(rules)
	for i, b := range needle {
		if b != 0 {
			t.Fatalf("needle[%d] = %d after ClearRules, want 0", i, b)
		}
	}
}

func TestPatternsReturnsDefensiveCopy(t *testing.T) {
	first, err := Patterns()
	if err != nil || len(first) == 0 {
		t.Fatalf("Patterns: %v (len=%d)", err, len(first))
	}
	origID := first[0].ID
	clear(first)

	second, err := Patterns()
	if err != nil || len(second) == 0 {
		t.Fatalf("second Patterns: %v (len=%d)", err, len(second))
	}
	if second[0].ID != origID || second[0].Re == nil {
		t.Fatalf("mutating returned slice corrupted cached patterns: got %+v, want ID %q", second[0], origID)
	}
}

func TestTokenShapesDoesNotFailOpenOnPatternLoadError(t *testing.T) {
	origTOML := secretPatternsTOML
	t.Cleanup(func() {
		secretPatternsTOML = origTOML
		patternsOnce = sync.Once{}
		patterns = nil
		errPatterns = nil
	})
	secretPatternsTOML = func() []byte { return []byte("not valid = [toml") }
	patternsOnce = sync.Once{}
	patterns = nil
	errPatterns = nil

	ghp := []byte("ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789")
	if _, _, err := TokenShapesChecked(ghp); err == nil {
		t.Fatal("TokenShapesChecked succeeded with invalid embedded TOML")
	}
	if _, err := HasTokenShapeChecked(ghp); err == nil {
		t.Fatal("HasTokenShapeChecked succeeded with invalid embedded TOML")
	}

	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s failed open instead of panicking on pattern load error", name)
			}
		}()
		fn()
	}
	assertPanics("TokenShapes", func() { _, _ = TokenShapes(ghp) })
	assertPanics("HasTokenShape", func() { _ = HasTokenShape(ghp) })
}

func TestStripANSIEnablesSGRWrappedTokenRedaction(t *testing.T) {
	ghp := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	in := []byte("\x1b]0;title\x07\x1b[31m" + ghp + "\x1b[0m")
	stripped := StripANSI(in)
	if string(stripped) != ghp {
		t.Fatalf("StripANSI = %q, want %q", stripped, ghp)
	}
	got, n := TokenShapes(stripped)
	if n != 1 || string(got) != PlaceholderForPattern("github-pat") {
		t.Fatalf("TokenShapes(StripANSI) = (%q, %d), want (%q, 1)", got, n, PlaceholderForPattern("github-pat"))
	}
}
