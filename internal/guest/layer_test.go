package guest

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestGuestChangesAndLayerStream(t *testing.T) {
	saveRoot := t.TempDir()
	upperDir := t.TempDir()

	writeFile := func(base, rel, body string, mode os.FileMode) {
		t.Helper()
		full := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}

	// Populate fake merged root with both normal files and excluded paths.
	writeFile(saveRoot, "etc/myapp.conf", "mode=ok\n", 0o644)
	writeFile(saveRoot, "usr/local/bin/mytool", "#!/bin/sh\necho ok\n", 0o755)
	writeFile(saveRoot, "home/agent/.bashrc", "export FOO=1\n", 0o644)
	writeFile(saveRoot, "home/agent/.codex/auth.json", `{"tokens":{"access_token":"secret"}}`, 0o600)
	writeFile(saveRoot, "home/agent/.ssh/id_ed25519", "PRIVATE KEY", 0o600)
	writeFile(saveRoot, "home/agent/.env", "SECRET=1", 0o600)
	writeFile(saveRoot, "work/repo/file.go", "package main", 0o644)
	writeFile(saveRoot, "tmp/scratch.txt", "temp", 0o644)
	writeFile(saveRoot, "proc/1/status", "Name: init", 0o444)
	writeFile(saveRoot, "opt/agents/bin/claude", "bin", 0o755)
	writeFile(saveRoot, "etc/decoy.key", "decoy", 0o600)
	if err := os.Symlink("/usr/local/bin/mytool", filepath.Join(saveRoot, "usr/local/bin/mytool-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(saveRoot, "etc/myapp.conf"), filepath.Join(saveRoot, "etc/myapp-hard.conf")); err != nil {
		t.Fatal(err)
	}

	// Populate overlay upperdir with changed files.
	writeFile(upperDir, "etc/myapp.conf", "mode=ok\n", 0o644)
	writeFile(upperDir, "usr/local/bin/mytool", "#!/bin/sh\necho ok\n", 0o755)

	var synced atomic.Int32
	supConn, guestConn := net.Pipe()
	runDir := t.TempDir()
	done := make(chan error, 1)
	go func() {
		done <- RunConnWithOptions(guestConn, runDir, RunOptions{
			MicroVM:      true,
			OverlayUpper: upperDir,
			SaveRootDir:  saveRoot,
			SaveSyncFunc: func() { synced.Add(1) },
		})
	}()

	sess := link.New(supConn, link.Supervisor, link.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctl, err := sess.Open(ctx, link.KindCtl, nil)
	if err != nil {
		t.Fatalf("open ctl: %v", err)
	}
	defer func() {
		_ = ctl.Close()
		_ = sess.Close()
		_ = supConn.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("guest runner did not exit")
		}
	}()

	// Paginated ctl "changes" request (MaxEntries: 1 exercises pagination).
	var allChanges []string
	offset := 0
	for id := uint64(1); ; id++ {
		resp := ctlCallTest(t, ctl, id, "changes", ChangesReq{Offset: offset, MaxEntries: 1})
		if !resp.OK {
			t.Fatalf("changes failed: %+v", resp.Error)
		}
		var page ChangesResp
		if err := json.Unmarshal(resp.Result, &page); err != nil {
			t.Fatalf("decode changes: %v", err)
		}
		allChanges = append(allChanges, page.Paths...)
		if page.NextOffset <= offset {
			break
		}
		offset = page.NextOffset
	}
	for _, want := range []string{"/etc/myapp.conf", "/usr/local/bin/mytool", "/home/agent/.bashrc"} {
		if !slices.Contains(allChanges, want) {
			t.Errorf("changes %v missing %q", allChanges, want)
		}
	}
	for _, excluded := range []string{"/home/agent/.ssh/id_ed25519", "/home/agent/.codex/auth.json", "/home/agent/.env"} {
		if slices.Contains(allChanges, excluded) {
			t.Errorf("changes %v unexpectedly included excluded home file %q", allChanges, excluded)
		}
	}

	// Open link.KindLayer stream and inspect tar archive.
	layerSt, err := sess.Open(ctx, link.KindLayer, LayerHeader{
		GuestHome:  "/home/agent",
		DecoyPaths: []string{"/etc/decoy.key"},
	})
	if err != nil {
		t.Fatalf("open layer stream: %v", err)
	}
	defer layerSt.Close()

	tr := tar.NewReader(layerSt)
	entries := map[string]*tar.Header{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read layer tar: %v", err)
		}
		cp := *hdr
		entries[hdr.Name] = &cp
	}

	if synced.Load() != 1 {
		t.Errorf("SaveSyncFunc calls = %d, want 1", synced.Load())
	}
	for _, want := range []string{"etc/myapp.conf", "usr/local/bin/mytool", "usr/local/bin/mytool-link", "home/agent/.bashrc"} {
		if _, ok := entries[want]; !ok {
			t.Errorf("layer tar missing %q (got keys: %v)", want, entries)
		}
	}
	if h := entries["usr/local/bin/mytool-link"]; h == nil || h.Typeflag != tar.TypeSymlink || h.Linkname != "/usr/local/bin/mytool" {
		t.Errorf("unexpected symlink header: %+v", h)
	}
	// Hardlink pair: one is TypeReg, the other is TypeLink referencing it.
	h1, h2 := entries["etc/myapp.conf"], entries["etc/myapp-hard.conf"]
	isHardlinkPair := h1 != nil && h2 != nil &&
		((h1.Typeflag == tar.TypeReg && h2.Typeflag == tar.TypeLink) ||
			(h2.Typeflag == tar.TypeReg && h1.Typeflag == tar.TypeLink))
	if !isHardlinkPair {
		t.Errorf("expected hardlink preservation between etc/myapp.conf and etc/myapp-hard.conf: h1=%+v h2=%+v", h1, h2)
	}
	for _, gone := range []string{
		"home/agent/.codex/auth.json",
		"home/agent/.ssh/id_ed25519",
		"home/agent/.env",
		"work/repo/file.go",
		"tmp/scratch.txt",
		"proc/1/status",
		"opt/agents/bin/claude",
		"etc/decoy.key",
	} {
		if _, ok := entries[gone]; ok {
			t.Errorf("excluded path %q must not appear in guest layer tar", gone)
		}
	}
}

func TestCollectChangesBudgetsEncodedJSONSizeBelowMaxFrame(t *testing.T) {
	upperDir := t.TempDir()
	// Create 3,000 filenames filled with control byte 0x01, which expands 6x in
	// JSON (\u0001). Raw lengths are ~700 KiB (< 2 MiB), while single-page JSON
	// would exceed proto.MaxFrame (4 MiB) without JSON-encoded budgeting.
	prefix := strings.Repeat("\x01", 230)
	for i := range 3000 {
		name := fmt.Sprintf("%s%04d", prefix, i)
		if err := os.WriteFile(filepath.Join(upperDir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	r := &runner{opts: RunOptions{OverlayUpper: upperDir}}
	var seen, pages int
	offset := 0
	for {
		resp := r.collectChanges(ChangesReq{Offset: offset})
		raw, err := json.Marshal(resp)
		if err != nil {
			t.Fatalf("marshal page %d: %v", pages, err)
		}
		var out bytes.Buffer
		if err := proto.NewWriter(&out).WriteJSON(proto.TResponse, proto.Response{ID: 1, OK: true, Result: raw}); err != nil {
			t.Fatalf("page %d (%d paths, %d JSON bytes) failed WriteJSON: %v", pages, len(resp.Paths), len(raw), err)
		}
		seen += len(resp.Paths)
		pages++
		if resp.NextOffset <= offset {
			break
		}
		offset = resp.NextOffset
	}
	if seen != 3000 {
		t.Fatalf("collected %d paths across %d pages, want 3000", seen, pages)
	}
	if pages < 2 {
		t.Fatalf("expected pagination across >= 2 pages for JSON-expanded control paths, got %d", pages)
	}
}
