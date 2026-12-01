package feed

import (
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
	if _, err := ParseBytes(nil); err == nil {
		t.Fatal("ParseBytes(nil) succeeded, want error")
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
	} {
		if got := NormalizeEcosystem(tc.eco); got != tc.wantEco {
			t.Errorf("NormalizeEcosystem(%q) = %q, want %q", tc.eco, got, tc.wantEco)
		}
		if got := NormalizePackage(tc.eco, tc.pkg); got != tc.wantPkg {
			t.Errorf("NormalizePackage(%q, %q) = %q, want %q", tc.eco, tc.pkg, got, tc.wantPkg)
		}
	}
}
