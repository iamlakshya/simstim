package feed

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestEncodeAndParseRoundTrip(t *testing.T) {
	doc := api.FeedDocument{
		Source: "test",
		Records: []api.FeedRecord{{
			ID:        "MAL-1",
			Ecosystem: "PyPI",
			Package:   "Bad_Pkg.Name",
			Versions:  []string{"1.0.0"},
		}},
	}
	gz, err := EncodeGzip(doc)
	if err != nil {
		t.Fatalf("EncodeGzip: %v", err)
	}
	got, err := ParseBytes(gz)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	if len(got.Records) != 1 || got.Records[0].ID != "MAL-1" {
		t.Fatalf("ParseBytes = %+v", got)
	}
	// Plain JSON document decodes cleanly too.
	plain, err := ParseBytes([]byte(`{"source":"plain","records":[{"id":"MAL-2","ecosystem":"npm","package":"evil"}]}`))
	if err != nil || plain.Source != "plain" || len(plain.Records) != 1 {
		t.Fatalf("ParseBytes(plain) = (%+v, %v)", plain, err)
	}
	if _, err := ParseBytes(nil); err == nil {
		t.Fatal("ParseBytes(nil) succeeded, want error")
	}
}

func TestParseBytesRejectsNonObjectAndCorruptInputs(t *testing.T) {
	gzipBytes := func(raw []byte) []byte {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		if _, err := gw.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := gw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	for name, raw := range map[string][]byte{
		"null":             []byte("null"),
		"whitespace null":  []byte(" \n\tnull\n"),
		"gzipped null":     gzipBytes([]byte("null")),
		"json array":       []byte("[]"),
		"json string":      []byte(`"hello"`),
		"whitespace only":  []byte("   \n\t"),
		"corrupt json":     []byte("{not-json"),
		"corrupt gzip":     {0x1f, 0x8b, 0x08, 0x00, 0xff},
		"trailing garbage": []byte(`{"source":"ok"} {}`),
	} {
		if _, err := ParseBytes(raw); err == nil {
			t.Errorf("ParseBytes(%s) succeeded, want error", name)
		}
	}
}

func TestFeedRespectsMaxDecodedBytesCap(t *testing.T) {
	oldCap := maxDecodedBytes
	maxDecodedBytes = 1024
	t.Cleanup(func() { maxDecodedBytes = oldCap })

	oversizedDoc := api.FeedDocument{
		Source: strings.Repeat("x", maxDecodedBytes+64),
	}
	if _, err := EncodeGzip(oversizedDoc); err == nil {
		t.Fatal("EncodeGzip accepted document exceeding maxDecodedBytes, want error")
	}

	oversizedJSON := []byte(`{"source":"` + strings.Repeat("a", maxDecodedBytes+64) + `"}`)
	if _, err := ParseBytes(oversizedJSON); err == nil {
		t.Fatal("ParseBytes accepted plain JSON exceeding maxDecodedBytes, want error")
	}

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(oversizedJSON); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseBytes(buf.Bytes()); err == nil {
		t.Fatal("ParseBytes accepted gzipped JSON exceeding maxDecodedBytes, want error")
	}
}

func TestNormalizeEcosystemAndPackage(t *testing.T) {
	for _, tc := range []struct {
		eco, pkg, wantEco, wantPkg string
	}{
		{"npm", "Left-Pad", "npm", "left-pad"},
		{"pypi", "Foo_Bar..Baz", "PyPI", "foo-bar-baz"},
		{"cargo", "my_crate", "crates.io", "my-crate"},
		{"golang", "github.com/Org/Repo", "Go", "github.com/Org/Repo"},
		{"  Crates.IO ", "  Some_Pkg ", "crates.io", "some-pkg"},
		{"unknown", "  MixedCase ", "unknown", "mixedcase"},
		{"", "", "", ""},
		{"pypi", "   ", "PyPI", ""},
	} {
		if got := NormalizeEcosystem(tc.eco); got != tc.wantEco {
			t.Errorf("NormalizeEcosystem(%q) = %q, want %q", tc.eco, got, tc.wantEco)
		}
		if got := NormalizePackage(tc.eco, tc.pkg); got != tc.wantPkg {
			t.Errorf("NormalizePackage(%q, %q) = %q, want %q", tc.eco, tc.pkg, got, tc.wantPkg)
		}
	}
}
