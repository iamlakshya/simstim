package host

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestCopyInRefusesGuestSymlinkEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require unix")
	}
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	workDir := filepath.Join(tmp, "work")
	victimDir := filepath.Join(tmp, "victim")
	stageDir := filepath.Join(tmp, "stage")
	for _, d := range []string{workDir, victimDir, filepath.Join(stageDir, "copy", "0"), filepath.Join(stageDir, "copy", "1", "dir")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(victimDir, filepath.Join(workDir, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "copy", "0", "payload.txt"), []byte("ESCAPED"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "copy", "1", "dir", "nested.txt"), []byte("ESCAPED-DIR"), 0o600); err != nil {
		t.Fatal(err)
	}

	m := &Manifest{
		ID:  "cpsec001",
		Cwd: workDir,
		Wall: &WallRecord{
			Level:          "process",
			Driver:         "process",
			WorkspaceHost:  workDir,
			WorkspaceGuest: "/work",
		},
	}

	// 1. File copy through guest-planted workspace symlink must fail closed.
	err := applyStagedCopies(m, stageDir, []api.CopyInFile{
		{StageRel: "copy/0/payload.txt", GuestPath: "/work/escape/pwned.txt"},
	})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "cp_path" {
		t.Fatalf("file copy through workspace symlink = %v, want cp_path error", err)
	}
	if _, statErr := os.Lstat(filepath.Join(victimDir, "pwned.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("payload escaped workspace into victimDir: statErr=%v", statErr)
	}

	// 2. Directory copy through guest-planted workspace symlink must fail closed.
	err = applyStagedCopies(m, stageDir, []api.CopyInFile{
		{StageRel: "copy/1/dir", GuestPath: "/work/escape/sub", IsDir: true},
	})
	if !errors.As(err, &pe) || pe.Code != "cp_path" {
		t.Fatalf("dir copy through workspace symlink = %v, want cp_path error", err)
	}
	if _, statErr := os.Lstat(filepath.Join(victimDir, "sub", "nested.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("directory payload escaped workspace into victimDir: statErr=%v", statErr)
	}
}

func TestBridgeInsideRefusesUploadFramesAndMissingSessionUpload(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	var out bytes.Buffer
	b := &bridge{
		w:       proto.NewWriter(&out),
		uploads: map[uint64]*upload{},
	}

	beginPayload, _ := json.Marshal(proto.UploadBegin{ID: 7, Session: "abcd2345", Name: "x.png", Size: 5})
	if !b.refuseInside(proto.Frame{Type: proto.TUploadBegin, Payload: beginPayload}, errCallerInside) {
		t.Fatal("refuseInside did not refuse TUploadBegin")
	}
	if !b.refuseInside(proto.Frame{Type: proto.TUploadChunk, Payload: proto.EncodeChunk(7, []byte("hello"))}, errCallerInside) {
		t.Fatal("refuseInside did not refuse TUploadChunk")
	}
	endPayload, _ := json.Marshal(proto.UploadEnd{ID: 8, SHA256: strings.Repeat("0", 64)})
	if !b.refuseInside(proto.Frame{Type: proto.TUploadEnd, Payload: endPayload}, errCallerInside) {
		t.Fatal("refuseInside did not refuse TUploadEnd")
	}

	// uploadBegin for a nonexistent session ID must refuse and not create PasteDir.
	out.Reset()
	b.uploadBegin(context.Background(), beginPayload)
	if _, err := os.Stat(paths.PasteDir("abcd2345")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("uploadBegin created PasteDir for nonexistent session: err=%v", err)
	}
	f, err := proto.Read(bufio.NewReader(&out))
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		t.Fatalf("unmarshal reply: %v", err)
	}
	if resp.OK || resp.Error == nil || resp.Error.Code != "not_found" || resp.Error.Hint == "" {
		t.Fatalf("missing-session upload reply = %+v, want not_found with hint", resp)
	}
}

func TestBridgeUploadReportsWriteError(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	m := &Manifest{ID: "ab234567", Agent: AgentInfo{Kind: "shell"}, Cwd: tmp}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	b := &bridge{
		w:       proto.NewWriter(&out),
		uploads: map[uint64]*upload{},
	}

	payload := []byte("hello world")
	sum := sha256.Sum256(payload)
	beginPayload, _ := json.Marshal(proto.UploadBegin{ID: 11, Session: m.ID, Name: "a.txt", Size: int64(len(payload))})
	b.uploadBegin(context.Background(), beginPayload)

	b.umu.Lock()
	up := b.uploads[11]
	b.umu.Unlock()
	if up == nil || up.f == nil {
		t.Fatal("expected active direct upload")
	}
	// Close the backing file descriptor to force Write failure during uploadChunk.
	_ = up.f.Close()

	b.uploadChunk(proto.EncodeChunk(11, payload))
	endPayload, _ := json.Marshal(proto.UploadEnd{ID: 11, SHA256: hex.EncodeToString(sum[:])})
	b.uploadEnd(endPayload)

	f, err := proto.Read(bufio.NewReader(&out))
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		t.Fatalf("unmarshal reply: %v", err)
	}
	if resp.OK || resp.Error == nil || resp.Error.Code != "upload" || resp.Error.Hint == "" {
		t.Fatalf("write-error upload reply = %+v, want upload error with hint", resp)
	}
	if matches, _ := filepath.Glob(filepath.Join(paths.PasteDir(m.ID), "*")); len(matches) != 0 {
		t.Fatalf("expected temp and final files cleaned up on write error, found: %v", matches)
	}
}

func TestInstallFeedHintsCarryBrandName(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	_, err := InstallFeed(api.FeedInstallArgs{
		Part:   "missing.part",
		Size:   10,
		SHA256: strings.Repeat("a", 64),
	})
	var pe *proto.Error
	if !errors.As(err, &pe) || !strings.Contains(pe.Hint, brand.Name+" host upgrade --feed") {
		t.Fatalf("InstallFeed hint = %v, want %q", err, brand.Name+" host upgrade --feed")
	}
}
