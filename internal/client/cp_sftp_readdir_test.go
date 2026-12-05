package client

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
)

type countingReaddirWriter struct {
	w       io.WriteCloser
	readdir atomic.Int32
	hdr     [9]byte
	hdrN    int
	hdrNeed int
	rem     int64
}

func (c *countingReaddirWriter) Write(p []byte) (int, error) {
	rem := p
	for len(rem) > 0 {
		if c.rem > 0 {
			skip := min(int64(len(rem)), c.rem)
			c.rem -= skip
			rem = rem[skip:]
			continue
		}
		if c.hdrN < 4 {
			take := min(4-c.hdrN, len(rem))
			copy(c.hdr[c.hdrN:], rem[:take])
			c.hdrN += take
			rem = rem[take:]
			if c.hdrN < 4 {
				continue
			}
			total := 4 + int64(binary.BigEndian.Uint32(c.hdr[:4]))
			c.hdrNeed = int(min(9, total))
			if c.hdrNeed == 4 {
				c.hdrN = 0
				continue
			}
			c.rem = total - int64(c.hdrNeed)
		}
		take := min(c.hdrNeed-c.hdrN, len(rem))
		copy(c.hdr[c.hdrN:], rem[:take])
		c.hdrN += take
		rem = rem[take:]
		if c.hdrN == c.hdrNeed {
			if c.hdrNeed >= 5 && c.hdr[4] == sshFxpReaddir {
				c.readdir.Add(1)
			}
			c.hdrN = 0
		}
	}
	return c.w.Write(p)
}

func (c *countingReaddirWriter) Close() error { return c.w.Close() }

func newCountingTestSFTP(t *testing.T, workDir string) (*sftp.Client, *atomic.Int32) {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srv, err := sftp.NewServer(testPipeRWC{r: c2sR, w: s2cW}, sftp.WithServerWorkingDirectory(workDir))
	if err != nil {
		t.Fatalf("sftp server: %v", err)
	}
	go func() {
		_ = srv.Serve()
		_ = s2cW.Close()
	}()
	cw := &countingReaddirWriter{w: c2sW}
	sc, err := newBoundedSFTPClientPipe(s2cR, cw)
	if err != nil {
		t.Fatalf("newBoundedSFTPClientPipe: %v", err)
	}
	t.Cleanup(func() {
		unregisterSFTPReadDirGuard(sc)
		_ = sc.Close()
		_ = c2sW.Close()
	})
	return sc, &cw.readdir
}

func TestBoundedSFTPReadDirStopsBeforeReceivingFullDirectory(t *testing.T) {
	remote := t.TempDir()
	local := t.TempDir()
	bigDir := filepath.Join(remote, "big")
	if err := os.MkdirAll(bigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Create 600 files (~5 server batches of 128 entries each).
	for i := range 600 {
		if err := os.WriteFile(filepath.Join(bigDir, fmt.Sprintf("f-%04d.txt", i)), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(remote, "small.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sc, readdirCount := newCountingTestSFTP(t, remote)

	var ue *UserError
	if _, err := CopyFromSFTP(sc, "big", local, CopyOptions{MaxEntries: 10}); !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("CopyFromSFTP(big, MaxEntries=10) = %v, want cp_too_big", err)
	}
	// Must stop on the very first 128-entry SSH_FXP_NAME batch rather than
	// reading all 5 batches.
	if got := readdirCount.Load(); got != 1 {
		t.Fatalf("SSH_FXP_READDIR packets sent = %d, want 1", got)
	}

	// The SFTP connection must remain healthy for subsequent operations.
	res, err := CopyFromSFTP(sc, "small.txt", local, CopyOptions{})
	if err != nil {
		t.Fatalf("CopyFromSFTP(small.txt) after bounded stop: %v", err)
	}
	if res.Files != 1 {
		t.Fatalf("small.txt res = %+v, want 1 file", res)
	}
}

func TestBoundedSFTPReadDirAppliesToRemoteConversationWalkers(t *testing.T) {
	remoteHome := t.TempDir()
	laptopHome := t.TempDir()
	projectDir := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(projectDir, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(projectDir)

	// Populate a large remote Claude slug dir (600 files).
	slugDir := filepath.Join(remoteHome, ".claude", "projects", agents.ConversationSlug(canonProject))
	if err := os.MkdirAll(slugDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range 600 {
		if err := os.WriteFile(filepath.Join(slugDir, fmt.Sprintf("t-%04d.jsonl", i)), []byte(`{"type":"user"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Also populate a large remote Codex JSONL dir (600 files).
	codexDir := filepath.Join(remoteHome, ".codex", "sessions")
	if err := os.MkdirAll(codexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	codexLine := marshalJSONLine(t, map[string]string{"cwd": canonProject})
	for i := range 600 {
		if err := os.WriteFile(filepath.Join(codexDir, fmt.Sprintf("rollout-%04d.jsonl", i)), []byte(codexLine), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	sc, readdirCount := newCountingTestSFTP(t, remoteHome)
	remoteHomeSFTP := testSFTPPath(remoteHome)
	var ue *UserError

	claudeSess := &Session{
		ID:    "s1",
		Agent: "claude",
		Cwd:   canonProject,
		Wall:  &api.WallInfo{Level: api.LevelProcess, GuestHome: remoteHomeSFTP, WorkspaceGuest: canonProject},
	}
	if _, err := ProbeSessionConversationOnWithOptions(sc, claudeSess, canonProject, ProbeConversationOptions{
		HomeDir:    laptopHome,
		MaxEntries: 10,
	}); !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("ProbeSessionConversationOn(claude, MaxEntries=10) = %v, want cp_too_big", err)
	}
	if got := readdirCount.Load(); got != 1 {
		t.Fatalf("claude SSH_FXP_READDIR packets = %d, want 1", got)
	}

	readdirCount.Store(0)
	codexSess := &Session{
		ID:    "s2",
		Agent: "codex",
		Cwd:   canonProject,
		Wall:  &api.WallInfo{Level: api.LevelProcess, GuestHome: remoteHomeSFTP, WorkspaceGuest: canonProject},
	}
	if _, err := PullSessionConversationOn(sc, codexSess, canonProject, PullConversationOptions{
		HomeDir:    laptopHome,
		MaxEntries: 10,
	}); !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("PullSessionConversationOn(codex, MaxEntries=10) = %v, want cp_too_big", err)
	}
	if got := readdirCount.Load(); got != 1 {
		t.Fatalf("codex SSH_FXP_READDIR packets = %d, want 1", got)
	}
}

func TestSFTPReadDirGuardRejectsEmptyBatchAndOversizedPacket(t *testing.T) {
	g := newSFTPReadDirGuard()
	finish := g.begin(10)
	if g.recordNameBatch(64, 0) {
		t.Fatal("expected count=0 SSH_FXP_NAME batch to be rejected")
	}
	if !finish() {
		t.Fatal("expected guard.exceeded = true after count=0 batch")
	}

	finish = g.begin(10)
	if g.recordNameBatch(maxSFTPReadDirPacketBytes+1, 1) {
		t.Fatal("expected oversized SSH_FXP_NAME packet to be rejected")
	}
	if !finish() {
		t.Fatal("expected guard.exceeded = true after oversized packet")
	}
}
