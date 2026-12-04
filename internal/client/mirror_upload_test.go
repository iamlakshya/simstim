package client

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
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

func TestUploadMirrorGitSeedTranslatesGrowingUntrackedToCopyTooBig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	repo := filepath.Join(home, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "init", "-b", "main")
	runClientGit(t, repo, "config", "user.name", "Dev")
	runClientGit(t, repo, "config", "user.email", "dev@example.com")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("init\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "add", "a.txt")
	runClientGit(t, repo, "commit", "-m", "init")

	extra := filepath.Join(repo, "grow.bin")
	if err := os.WriteFile(extra, []byte("small"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := DefaultSettings()
	s.Sandbox.CPMax = "1KB"
	pm, err := PrepareMirrorFolder(context.Background(), repo, "claude", s, Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder: %v", err)
	}
	defer pm.Cleanup()

	// Grow the untracked file past cpMax between preparation and upload.
	if err := os.WriteFile(extra, bytes.Repeat([]byte("z"), 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	sc := newTestSFTP(t, t.TempDir())
	_, _, err = UploadMirrorStage(sc, pm)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "cp_too_big" || ue.Kind != KindRefused {
		t.Fatalf("UploadMirrorStage(growing untracked) err = %#v, want cp_too_big/KindRefused", err)
	}
	if !strings.Contains(ue.Hint, "cp_max") {
		t.Fatalf("Hint = %q, want cp_max guidance", ue.Hint)
	}
}

func TestStartMirroredSessionWithSurfacesDeferredCleanupFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake POSIX ssh helper script")
	}
	var deleteCalls atomic.Int32
	conn := dialStubBridgeConn(t, "box", []string{api.FeatureMirror, api.FeatureSFTP, api.FeatureSeed}, func(req proto.Request) (any, *proto.Error) {
		if req.Op == api.OpDelete {
			deleteCalls.Add(1)
			return nil, &proto.Error{Code: "delete_failed", Message: "host storage locked"}
		}
		return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
	})
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte("#!/bin/sh\necho 'sftp boom' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, err := StartMirroredSessionWith(context.Background(), conn, Host{Name: "box", SSH: "127.0.0.1"}, NewArgs{Name: "m1"}, &PreparedMirror{Mode: MirrorModeCopy}, func(context.Context, NewArgs) (*Session, error) {
		return &Session{ID: "abcd2345", Name: "m1"}, nil
	})
	if deleteCalls.Load() != 1 {
		t.Fatalf("deleteCalls = %d, want 1", deleteCalls.Load())
	}
	var ue *UserError
	if !errors.As(err, &ue) {
		t.Fatalf("err = %T (%v), want *UserError", err, err)
	}
	if !strings.Contains(ue.Msg, "box/abcd2345") || !strings.Contains(ue.Msg, "host storage locked") {
		t.Fatalf("Msg = %q, want box/abcd2345 and delete failure", ue.Msg)
	}
	if !strings.Contains(ue.Hint, brand.Name+" rm box/abcd2345") {
		t.Fatalf("Hint = %q, want %s rm box/abcd2345", ue.Hint, brand.Name)
	}
}
