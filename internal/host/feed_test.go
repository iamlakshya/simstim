package host

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/feed"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestInstallFeedVerifiesDigestAndInstallsAtomically(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	doc := api.FeedDocument{
		Source:      "https://github.com/ossf/malicious-packages",
		Licence:     "Apache-2.0",
		GeneratedAt: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
		Records: []api.FeedRecord{
			{ID: "MAL-2026-1234", Ecosystem: "npm", Package: "evil-pkg", Versions: []string{"1.0.0"}},
			{ID: "MAL-2026-5678", Ecosystem: "PyPI", Package: "bad_pkg", AllVersions: true},
		},
	}
	gz, err := feed.EncodeGzip(doc)
	if err != nil {
		t.Fatalf("EncodeFeedGzip: %v", err)
	}
	sum := sha256.Sum256(gz)
	shaHex := hex.EncodeToString(sum[:])

	if err := paths.EnsurePrivateDir(paths.ArtefactsIncomingDir()); err != nil {
		t.Fatal(err)
	}
	partName := "feed-test.part"
	partPath := filepath.Join(paths.ArtefactsIncomingDir(), partName)
	if err := os.WriteFile(partPath, gz, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := InstallFeed(api.FeedInstallArgs{
		Part:   partName,
		SHA256: shaHex,
		Size:   int64(len(gz)),
		Count:  2,
	})
	if err != nil {
		t.Fatalf("InstallFeed: %v", err)
	}
	if res.SHA256 != shaHex || res.Size != int64(len(gz)) || res.Count != 2 || res.Path != paths.FeedFile() {
		t.Fatalf("InstallFeed result = %+v", res)
	}

	// Incoming part is moved away; installed file has mode 0600 and decodes back.
	if _, err := os.Stat(partPath); !os.IsNotExist(err) {
		t.Fatalf("incoming part still exists: err=%v", err)
	}
	fi, err := os.Stat(paths.FeedFile())
	if err != nil {
		t.Fatalf("stat installed feed: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("installed feed perm = %#o, want 0600", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(paths.FeedFile())
	if err != nil {
		t.Fatal(err)
	}
	gotDoc, err := feed.ParseBytes(raw)
	if err != nil {
		t.Fatalf("ParseFeedBytes: %v", err)
	}
	if len(gotDoc.Records) != 2 || gotDoc.Records[0].ID != "MAL-2026-1234" {
		t.Fatalf("parsed feed = %+v", gotDoc)
	}
}

func TestInstallFeedRejectsBadPartDigestAndPayload(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	if err := paths.EnsurePrivateDir(paths.ArtefactsIncomingDir()); err != nil {
		t.Fatal(err)
	}

	// Path traversal in part name is refused.
	if _, err := InstallFeed(api.FeedInstallArgs{
		Part:   "../escape.part",
		SHA256: strings.Repeat("a", 64),
		Size:   10,
	}); err == nil {
		t.Fatal("expected traversal part name to fail")
	}

	// Digest mismatch removes the untrusted part and refuses install.
	partName := "bad-digest.part"
	partPath := filepath.Join(paths.ArtefactsIncomingDir(), partName)
	data := []byte("not matching")
	if err := os.WriteFile(partPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := InstallFeed(api.FeedInstallArgs{
		Part:   partName,
		SHA256: strings.Repeat("0", 64),
		Size:   int64(len(data)),
	})
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("digest mismatch err = %v", err)
	}
	if _, statErr := os.Stat(partPath); !os.IsNotExist(statErr) {
		t.Fatalf("bad part was not cleaned up: %v", statErr)
	}

	// Valid digest over corrupt JSON payload is refused and cleaned up.
	corruptName := "corrupt.part"
	corruptPath := filepath.Join(paths.ArtefactsIncomingDir(), corruptName)
	corrupt := []byte("{not-json")
	if err := os.WriteFile(corruptPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(corrupt)
	_, err = InstallFeed(api.FeedInstallArgs{
		Part:   corruptName,
		SHA256: hex.EncodeToString(sum[:]),
		Size:   int64(len(corrupt)),
	})
	if err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("corrupt payload err = %v", err)
	}
	if _, statErr := os.Stat(corruptPath); !os.IsNotExist(statErr) {
		t.Fatalf("corrupt part was not cleaned up: %v", statErr)
	}
}
