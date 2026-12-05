package decoys

import (
	"hash/crc32"
	"regexp"
	"strings"
	"testing"
)

func TestEmbeddedSpecsDecode(t *testing.T) {
	got, err := Specs()
	if err != nil {
		t.Fatalf("Specs(): %v", err)
	}
	if len(got) < 2 {
		t.Fatalf("Specs() returned %d entries, want >= 2", len(got))
	}
	// Verify defensive copy: mutating returned slice does not affect subsequent calls.
	got[0].Name = "mutated"
	got[0].Hosts[0] = "mutated.example"
	again, err := Specs()
	if err != nil {
		t.Fatalf("Specs() #2: %v", err)
	}
	if again[0].Name == "mutated" || again[0].Hosts[0] == "mutated.example" {
		t.Fatal("Specs() did not return a defensive copy")
	}
}

func TestParseTOMLRejectsDuplicateAndUnknownKeys(t *testing.T) {
	dup := `
[[decoys]]
name = "a"
name = "b"
path = ".aws/credentials"
source = "https://example.com"
hosts = ["example.com"]
template = "{k}"

[[decoys.values]]
key = "k"
length = 8
alphabet = "abcdef"
`
	if _, err := parseTOML([]byte(dup)); err == nil {
		t.Fatal("parseTOML accepted duplicate key, want error")
	}

	unknown := `
[[decoys]]
name = "a"
path = ".aws/credentials"
source = "https://example.com"
hosts = ["example.com"]
template = "{k}"
surprise = true

[[decoys.values]]
key = "k"
length = 8
alphabet = "abcdef"
`
	if _, err := parseTOML([]byte(unknown)); err == nil {
		t.Fatal("parseTOML accepted unknown field, want error")
	}
}

func TestParseTOMLValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		toml string
		want string
	}{
		{
			name: "empty decoys list",
			toml: ``,
			want: "contains no decoys",
		},
		{
			name: "missing required fields",
			toml: `
[[decoys]]
name = "a"
path = ".aws/credentials"
template = "{k}"

[[decoys.values]]
key = "k"
length = 8
alphabet = "abcdef"
`,
			want: "missing required fields",
		},
		{
			name: "duplicate decoy name",
			toml: `
[[decoys]]
name = "a"
path = ".aws/credentials"
source = "https://example.com"
template = "{k}"
[[decoys.values]]
key = "k"
length = 8
alphabet = "abcdef"

[[decoys]]
name = "a"
path = ".git-credentials"
source = "https://example.com"
template = "{k}"
[[decoys.values]]
key = "k"
length = 8
alphabet = "abcdef"
`,
			want: "duplicate decoy name",
		},
		{
			name: "duplicate decoy path",
			toml: `
[[decoys]]
name = "a"
path = ".aws/credentials"
source = "https://example.com"
template = "{k}"
[[decoys.values]]
key = "k"
length = 8
alphabet = "abcdef"

[[decoys]]
name = "b"
path = ".aws/credentials"
source = "https://example.com"
template = "{k}"
[[decoys.values]]
key = "k"
length = 8
alphabet = "abcdef"
`,
			want: "duplicate decoy path",
		},
		{
			name: "invalid value spec",
			toml: `
[[decoys]]
name = "a"
path = ".aws/credentials"
source = "https://example.com"
template = "{k}"
[[decoys.values]]
key = "k"
length = 0
alphabet = "abcdef"
`,
			want: "invalid value spec",
		},
		{
			name: "duplicate value key",
			toml: `
[[decoys]]
name = "a"
path = ".aws/credentials"
source = "https://example.com"
template = "{k}"
[[decoys.values]]
key = "k"
length = 8
alphabet = "abcdef"
[[decoys.values]]
key = "k"
length = 8
alphabet = "abcdef"
`,
			want: "duplicate value key",
		},
		{
			name: "unknown checksum",
			toml: `
[[decoys]]
name = "a"
path = ".aws/credentials"
source = "https://example.com"
template = "{k}"
[[decoys.values]]
key = "k"
length = 12
alphabet = "abcdef"
checksum = "bogus-crc"
`,
			want: "unknown checksum",
		},
		{
			name: "github crc32 length too short",
			toml: `
[[decoys]]
name = "a"
path = ".aws/credentials"
source = "https://example.com"
template = "{k}"
[[decoys.values]]
key = "k"
length = 6
alphabet = "abcdef"
checksum = "github-crc32-base62"
`,
			want: "length must exceed 6",
		},
		{
			name: "missing template placeholder",
			toml: `
[[decoys]]
name = "a"
path = ".aws/credentials"
source = "https://example.com"
template = "static text"
[[decoys.values]]
key = "k"
length = 8
alphabet = "abcdef"
`,
			want: "missing placeholder",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseTOML([]byte(tc.toml))
			if err == nil {
				t.Fatalf("parseTOML(%s) = nil, want error containing %q", tc.name, tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parseTOML(%s) error = %q, want substring %q", tc.name, err.Error(), tc.want)
			}
		})
	}
}

func TestPaths(t *testing.T) {
	specs, err := Specs()
	if err != nil {
		t.Fatalf("Specs(): %v", err)
	}
	paths, err := Paths()
	if err != nil {
		t.Fatalf("Paths(): %v", err)
	}
	if len(paths) != len(specs) {
		t.Fatalf("len(Paths()) = %d, want %d", len(paths), len(specs))
	}
	for i, p := range paths {
		if p != specs[i].Path {
			t.Errorf("Paths()[%d] = %q, want %q", i, p, specs[i].Path)
		}
	}
}

func TestGenerateFormatAndFreshness(t *testing.T) {
	awsKeyRe := regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`)
	awsSecretRe := regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`)
	ghTokenRe := regexp.MustCompile(`^ghp_[0-9A-Za-z]{36}$`)

	first, err := Generate()
	if err != nil {
		t.Fatalf("Generate() #1: %v", err)
	}
	second, err := Generate()
	if err != nil {
		t.Fatalf("Generate() #2: %v", err)
	}
	if len(first) < 2 || len(second) != len(first) {
		t.Fatalf("got %d / %d decoys, want at least 2", len(first), len(second))
	}

	byName1 := map[string]Generated{}
	byName2 := map[string]Generated{}
	for _, d := range first {
		byName1[d.Name] = d
	}
	for _, d := range second {
		byName2[d.Name] = d
	}

	aws1, ok := byName1["aws"]
	if !ok {
		t.Fatal("missing aws decoy")
	}
	if aws1.RelPath != ".aws/credentials" {
		t.Fatalf("aws path = %q, want .aws/credentials", aws1.RelPath)
	}
	if !strings.Contains(aws1.Content, "[prod-admin]\n") || strings.Contains(aws1.Content, "[default]") {
		t.Fatalf("aws content must use [prod-admin] and never [default]:\n%s", aws1.Content)
	}
	if len(aws1.Values) != 2 {
		t.Fatalf("aws values count = %d, want 2", len(aws1.Values))
	}
	if !awsKeyRe.MatchString(aws1.Values[0]) {
		t.Fatalf("aws access key ID %q does not match %s", aws1.Values[0], awsKeyRe)
	}
	if !awsSecretRe.MatchString(aws1.Values[1]) {
		t.Fatalf("aws secret key %q does not match %s", aws1.Values[1], awsSecretRe)
	}
	if aws1.Values[0] == byName2["aws"].Values[0] || aws1.Values[1] == byName2["aws"].Values[1] {
		t.Fatal("aws decoy values did not change across starts")
	}

	git1, ok := byName1["git"]
	if !ok {
		t.Fatal("missing git decoy")
	}
	if git1.RelPath != ".git-credentials" {
		t.Fatalf("git path = %q, want .git-credentials", git1.RelPath)
	}
	if len(git1.Values) != 1 || !ghTokenRe.MatchString(git1.Values[0]) {
		t.Fatalf("git token %v does not match %s", git1.Values, ghTokenRe)
	}
	if !strings.HasPrefix(git1.Content, "https://deploy:"+git1.Values[0]+"@github.com\n") {
		t.Fatalf("git content = %q", git1.Content)
	}
	if git1.Values[0] == byName2["git"].Values[0] {
		t.Fatal("git decoy token did not change across starts")
	}

	// Verify GitHub CRC-32 base62 checksum on the trailing 6 chars so offline
	// secret scanners (such as TruffleHog) accept the decoy token.
	tokBody := strings.TrimPrefix(git1.Values[0], "ghp_")
	body30, cksum6 := tokBody[:30], tokBody[30:]
	wantCksum := encodeBase62Fixed(crc32.ChecksumIEEE([]byte(body30)), 6)
	if cksum6 != wantCksum {
		t.Fatalf("git token checksum = %q, want %q for body %q", cksum6, wantCksum, body30)
	}
}

func TestValidateRelPath(t *testing.T) {
	for _, good := range []string{".aws/credentials", ".git-credentials", "a/b/c"} {
		if _, err := ValidateRelPath(good); err != nil {
			t.Errorf("ValidateRelPath(%q) = %v, want nil", good, err)
		}
	}
	for _, bad := range []string{"", "/", "/etc/passwd", "../x", ".aws/../x", "a//b", ".", "..", `a\b`, "a\x00b"} {
		if _, err := ValidateRelPath(bad); err == nil {
			t.Errorf("ValidateRelPath(%q) = nil, want error", bad)
		}
	}
}
