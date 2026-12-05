package sandbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestReadRepoFileRegularAndMissing(t *testing.T) {
	dir := t.TempDir()
	got, err := ReadRepoFile(dir, dir)
	if err != nil || got != nil {
		t.Fatalf("missing file: got (%+v, %v), want (nil, nil)", got, err)
	}

	body := []byte("[sandbox]\npreset = \"balanced\"\n")
	p := filepath.Join(dir, RepoFileRel())
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, body, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err = ReadRepoFile("/logical/repo", dir)
	if err != nil {
		t.Fatalf("ReadRepoFile: %v", err)
	}
	sum := sha256.Sum256(body)
	wantHash := hex.EncodeToString(sum[:])
	if got == nil || got.Repo != "/logical/repo" || !bytes.Equal(got.Bytes, body) || got.SHA256 != wantHash {
		t.Fatalf("got %+v, want repo=/logical/repo hash=%s", got, wantHash)
	}
}

func TestReadRepoFileRefusesEscapesSpecialAndOversized(t *testing.T) {
	t.Run("escaping symlink", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks require elevated privileges on Windows")
		}
		parent := t.TempDir()
		outside := filepath.Join(parent, "outside.toml")
		if err := os.WriteFile(outside, []byte("[sandbox]\npreset = \"locked\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		repo := filepath.Join(parent, "repo")
		p := filepath.Join(repo, RepoFileRel())
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, p); err != nil {
			t.Fatal(err)
		}
		_, err := ReadRepoFile(repo, repo)
		var rfe *RepoFileError
		if !errors.As(err, &rfe) {
			t.Fatalf("escaping symlink err = %v, want *RepoFileError", err)
		}
	})

	t.Run("broken symlink", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks require elevated privileges on Windows")
		}
		repo := t.TempDir()
		p := filepath.Join(repo, RepoFileRel())
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("does-not-exist.toml", p); err != nil {
			t.Fatal(err)
		}
		_, err := ReadRepoFile(repo, repo)
		var rfe *RepoFileError
		if !errors.As(err, &rfe) {
			t.Fatalf("broken symlink err = %v, want *RepoFileError", err)
		}
	})

	t.Run("directory", func(t *testing.T) {
		repo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repo, RepoFileRel()), 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := ReadRepoFile(repo, repo)
		var rfe *RepoFileError
		if !errors.As(err, &rfe) {
			t.Fatalf("directory err = %v, want *RepoFileError", err)
		}
	})

	t.Run("larger than 1 MiB", func(t *testing.T) {
		repo := t.TempDir()
		p := filepath.Join(repo, RepoFileRel())
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, bytes.Repeat([]byte("a"), MaxRepoFileBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := ReadRepoFile(repo, repo)
		var rfe *RepoFileError
		if !errors.As(err, &rfe) {
			t.Fatalf("oversized err = %v, want *RepoFileError", err)
		}
	})
}
