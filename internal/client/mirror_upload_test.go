package client

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestUploadMirrorStageRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	plain := filepath.Join(home, "docs")
	if err := os.MkdirAll(filepath.Join(plain, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plain, "sub", "run.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	pm, err := PrepareMirrorFolder(context.Background(), plain, "claude", DefaultSettings(), Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder: %v", err)
	}
	defer pm.Cleanup()

	stageDir := t.TempDir()
	sc := newTestSFTP(t, stageDir)
	seeds, wsCopy, err := UploadMirrorStage(sc, pm)
	if err != nil {
		t.Fatalf("UploadMirrorStage: %v", err)
	}
	if len(seeds) != 0 || wsCopy == nil || wsCopy.StageRel != "workspace" {
		t.Fatalf("got seeds=%v wsCopy=%+v", seeds, wsCopy)
	}
	uploaded := filepath.Join(stageDir, "workspace", "sub", "run.sh")
	fi, err := os.Stat(uploaded)
	if err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Fatalf("uploaded run.sh stat=(%v, %v), want executable", fi, err)
	}
}
