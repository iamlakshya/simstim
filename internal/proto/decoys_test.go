package proto

import (
	"bytes"
	"hash/crc32"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func TestDecoysTableMatchesGoTOML(t *testing.T) {
	got, err := Decoys()
	if err != nil {
		t.Fatalf("Decoys(): %v", err)
	}
	var doc struct {
		Decoys []DecoySpec `toml:"decoys"`
	}
	dec := toml.NewDecoder(bytes.NewReader(decoysTOML))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("go-toml/v2 decode decoys.toml: %v", err)
	}
	if !reflect.DeepEqual(got, doc.Decoys) {
		t.Fatalf("Decoys() mismatch with go-toml/v2:\ngot:  %+v\nwant: %+v", got, doc.Decoys)
	}
}

func TestGenerateDecoysFormatAndFreshness(t *testing.T) {
	awsKeyRe := regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`)
	awsSecretRe := regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`)
	ghTokenRe := regexp.MustCompile(`^ghp_[0-9A-Za-z]{36}$`)

	first, err := GenerateDecoys()
	if err != nil {
		t.Fatalf("GenerateDecoys() #1: %v", err)
	}
	second, err := GenerateDecoys()
	if err != nil {
		t.Fatalf("GenerateDecoys() #2: %v", err)
	}
	if len(first) < 2 || len(second) != len(first) {
		t.Fatalf("got %d / %d decoys, want at least 2", len(first), len(second))
	}

	byName1 := map[string]GeneratedDecoy{}
	byName2 := map[string]GeneratedDecoy{}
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

func TestValidateDecoyRelPath(t *testing.T) {
	for _, good := range []string{".aws/credentials", ".git-credentials", "a/b/c"} {
		if _, err := ValidateDecoyRelPath(good); err != nil {
			t.Errorf("ValidateDecoyRelPath(%q) = %v, want nil", good, err)
		}
	}
	for _, bad := range []string{"", "/", "/etc/passwd", "../x", ".aws/../x", "a//b", ".", "..", `a\b`, "a\x00b"} {
		if _, err := ValidateDecoyRelPath(bad); err == nil {
			t.Errorf("ValidateDecoyRelPath(%q) = nil, want error", bad)
		}
	}
}
