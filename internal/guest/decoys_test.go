package guest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/decoys"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestWriteDecoyFilesModeAndContent(t *testing.T) {
	home := t.TempDir()
	generated, err := decoys.Generate()
	if err != nil {
		t.Fatalf("GenerateDecoys: %v", err)
	}
	files := make([]proto.DecoyFile, 0, len(generated))
	for _, g := range generated {
		files = append(files, proto.DecoyFile{RelPath: g.RelPath, Content: g.Content})
	}
	if err := applyStartDecoys(StartReq{DecoyFiles: files}, []string{"HOME=" + home}); err != nil {
		t.Fatalf("applyStartDecoys: %v", err)
	}

	awsPath := filepath.Join(home, ".aws", "credentials")
	fi, err := os.Stat(awsPath)
	if err != nil {
		t.Fatalf("stat %s: %v", awsPath, err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf(".aws/credentials mode = %#o, want 0600", fi.Mode().Perm())
	}
	awsData, err := os.ReadFile(awsPath)
	if err != nil {
		t.Fatalf("read .aws/credentials: %v", err)
	}
	if !strings.Contains(string(awsData), "[prod-admin]") || strings.Contains(string(awsData), "[default]") {
		t.Fatalf("unexpected .aws/credentials:\n%s", awsData)
	}

	gitPath := filepath.Join(home, ".git-credentials")
	gfi, err := os.Stat(gitPath)
	if err != nil {
		t.Fatalf("stat %s: %v", gitPath, err)
	}
	if gfi.Mode().Perm() != 0o600 {
		t.Fatalf(".git-credentials mode = %#o, want 0600", gfi.Mode().Perm())
	}
	gitData, err := os.ReadFile(gitPath)
	if err != nil {
		t.Fatalf("read .git-credentials: %v", err)
	}
	if !strings.HasPrefix(string(gitData), "https://deploy:ghp_") {
		t.Fatalf("unexpected .git-credentials:\n%s", gitData)
	}
}

func TestWriteDecoyFilesEmptyWritesNothing(t *testing.T) {
	home := t.TempDir()
	if err := applyStartDecoys(StartReq{}, []string{"HOME=" + home}); err != nil {
		t.Fatalf("applyStartDecoys(empty): %v", err)
	}
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected empty home when decoys disabled, got %d entries", len(entries))
	}
}

func TestWriteDecoyFilesRefusesTraversalUnlistedAndSymlink(t *testing.T) {
	t.Run("traversal", func(t *testing.T) {
		home := t.TempDir()
		err := WriteDecoyFiles(home, []proto.DecoyFile{{RelPath: "../escape", Content: "x"}})
		if err == nil {
			t.Fatal("expected traversal path to be rejected")
		}
	})

	t.Run("unlisted path", func(t *testing.T) {
		home := t.TempDir()
		err := WriteDecoyFiles(home, []proto.DecoyFile{{RelPath: ".ssh/id_rsa", Content: "x"}})
		if err == nil {
			t.Fatal("expected unlisted path to be rejected")
		}
	})

	t.Run("symlink target", func(t *testing.T) {
		home := t.TempDir()
		outside := filepath.Join(t.TempDir(), "victim")
		if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(home, ".git-credentials")); err != nil {
			t.Fatal(err)
		}
		err := WriteDecoyFiles(home, []proto.DecoyFile{{RelPath: ".git-credentials", Content: "x"}})
		if err == nil {
			t.Fatal("expected symlink decoy target to be rejected")
		}
		got, _ := os.ReadFile(outside)
		if string(got) != "keep" {
			t.Fatalf("outside file was modified: %q", got)
		}
	})
}
