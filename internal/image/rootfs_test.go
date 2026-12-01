package image

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func TestStorePullAndEnsureRootfs(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	l := makeGzipLayer(t, []tarItem{
		{hdr: tar.Header{Name: "etc", Typeflag: tar.TypeDir, Mode: 0o755}},
		{hdr: tar.Header{Name: "etc/os-release", Mode: 0o644}, body: "ID=debian\n"},
		{hdr: tar.Header{Name: "etc/shadow", Mode: 0o640}, body: "root:*:0:0:::\n"},
		{hdr: tar.Header{Name: "etc/gshadow", Mode: 0o640}, body: "root:*::\n"},
		{hdr: tar.Header{Name: "etc/sudoers", Mode: 0o440}, body: "root ALL=(ALL) ALL\n"},
		{hdr: tar.Header{Name: "etc/environment", Mode: 0o644}, body: ""},
		{hdr: tar.Header{Name: "etc/ssh/ssh_config", Mode: 0o644}, body: "Host *\n"},
		{hdr: tar.Header{Name: "usr/bin/hello", Mode: 0o4755}, body: "#!/bin/sh\necho hi\n"},
		{hdr: tar.Header{Name: "usr/bin/hello-link", Typeflag: tar.TypeLink, Linkname: "usr/bin/hello"}},
		{hdr: tar.Header{Name: "bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin"}},
	}, types.OCILayer)
	img := makeImage(t, l)
	imgDigest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	refStr := host + "/acme/rootfs-test:1"
	ref, err := name.ParseReference(refStr, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatalf("remote.Write: %v", err)
	}

	storeDir := filepath.Join(t.TempDir(), "images")
	t.Cleanup(func() { _ = RemoveTree(storeDir) })
	s := NewStore(storeDir)
	popts := PullOptions{Insecure: true}

	rec, err := s.Pull(context.Background(), PullRequest{
		Ref:         refStr,
		Digest:      imgDigest.String(),
		Arch:        runtime.GOARCH,
		PullOptions: popts,
	})
	if err != nil {
		t.Fatalf("Pull: %v", err)
	}

	rfDir := s.RootfsPath(imgDigest.Hex)
	rfRec, ok := s.HasRootfs(imgDigest.Hex)
	if !ok || rfRec.PlatformDigest != imgDigest.String() || rfRec.RootHash != rec.RootHash || rfRec.TarSHA256 == "" {
		t.Fatalf("HasRootfs = (%+v, %v), want valid record matching %s / %s", rfRec, ok, imgDigest, rec.RootHash)
	}

	// Verify file contents, symlink, hard link, setuid stripping and read-only perms.
	gotOS, err := os.ReadFile(filepath.Join(rfDir, "etc", "os-release"))
	if err != nil || string(gotOS) != "ID=debian\n" {
		t.Fatalf("os-release = %q, %v", string(gotOS), err)
	}
	target, err := os.Readlink(filepath.Join(rfDir, "bin"))
	if err != nil || target != "usr/bin" {
		t.Fatalf("bin symlink = %q, %v", target, err)
	}
	fiHello, err := os.Stat(filepath.Join(rfDir, "usr", "bin", "hello"))
	if err != nil {
		t.Fatalf("stat usr/bin/hello: %v", err)
	}
	if fiHello.Mode()&os.ModeSetuid != 0 || fiHello.Mode().Perm() != 0o555 {
		t.Errorf("usr/bin/hello mode = %v, want 0555 without setuid", fiHello.Mode())
	}
	fiLink, err := os.Stat(filepath.Join(rfDir, "usr", "bin", "hello-link"))
	if err != nil || !os.SameFile(fiHello, fiLink) {
		t.Errorf("usr/bin/hello-link not hard-linked to hello: err=%v", err)
	}
	fiRoot, err := os.Stat(rfDir)
	if err != nil || fiRoot.Mode().Perm() != 0o555 {
		t.Errorf("rootfs dir mode = %v, want 0555", fiRoot.Mode())
	}

	// Root-only / host-sensitive /etc entries are excluded from unprivileged rootfs.
	for _, blocked := range []string{"etc/shadow", "etc/gshadow", "etc/sudoers", "etc/environment", "etc/ssh"} {
		if _, serr := os.Lstat(filepath.Join(rfDir, filepath.FromSlash(blocked))); !errors.Is(serr, os.ErrNotExist) {
			t.Errorf("blocked path %s should not exist in rootfs (err=%v)", blocked, serr)
		}
	}
	// Standard mountpoint dirs and synthetic /etc targets exist.
	for _, mp := range []string{"proc", "dev", "sys", "tmp", "var/tmp", "run", "home/agent", "work", "opt/" + brand.Name + "/bin", "opt/agents"} {
		fi, serr := os.Stat(filepath.Join(rfDir, filepath.FromSlash(mp)))
		if serr != nil || !fi.IsDir() {
			t.Errorf("missing mountpoint dir %s: %v", mp, serr)
		}
	}
	for _, etcFile := range []string{"etc/passwd", "etc/group", "etc/hosts", "etc/resolv.conf"} {
		fi, serr := os.Lstat(filepath.Join(rfDir, filepath.FromSlash(etcFile)))
		if serr != nil || !fi.Mode().IsRegular() {
			t.Errorf("missing synthetic mountpoint file %s: %v", etcFile, serr)
		}
	}

	// EnsureRootfs hits fast path by ref, digest, and short prefix without hitting registry.
	for _, q := range []string{refStr, imgDigest.String(), imgDigest.Hex[:12]} {
		gotRec, gotDir, err := s.EnsureRootfs(context.Background(), PullRequest{
			Ref:  q,
			Arch: runtime.GOARCH,
		})
		if err != nil || gotDir != rfDir || gotRec.PlatformDigest != imgDigest.String() {
			t.Fatalf("EnsureRootfs(%q) = (%+v, %q, %v), want %q", q, gotRec, gotDir, err, rfDir)
		}
	}

	// Legacy store upgrade: delete rootfs/ and rootfs.json (keeping rootfs.img + image.json),
	// then EnsureRootfs fetches strictly by stored platform digest and unpacks rootfs/ again.
	if err := RemoveTree(rfDir); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(s.rootfsRecordPath(imgDigest.Hex))
	if _, ok := s.HasRootfs(imgDigest.Hex); ok {
		t.Fatal("HasRootfs still true after deleting rootfs")
	}
	gotRec, gotDir, err := s.EnsureRootfs(context.Background(), PullRequest{
		Ref:         imgDigest.String(),
		Arch:        runtime.GOARCH,
		PullOptions: popts,
	})
	if err != nil || gotDir != rfDir || gotRec.RootHash != rec.RootHash {
		t.Fatalf("EnsureRootfs legacy unpack = (%+v, %q, %v)", gotRec, gotDir, err)
	}
	if _, ok := s.HasRootfs(imgDigest.Hex); !ok {
		t.Fatal("HasRootfs false after legacy unpack")
	}

	// Missing custom image fails with CodeNotFound and a Try hint.
	_, _, err = s.EnsureRootfs(context.Background(), PullRequest{
		Ref:  "ghcr.io/acme/not-pulled:1",
		Arch: runtime.GOARCH,
	})
	ie, isIE := AsError(err)
	if !isIE || ie.Code != CodeNotFound || !strings.Contains(ie.Hint, "image pull") {
		t.Fatalf("missing custom image err = %v, want %s with image pull hint", err, CodeNotFound)
	}

	// Remove cleanly deletes the sealed read-only rootfs tree.
	if _, err := s.Remove(imgDigest.Hex[:12], nil); err != nil {
		t.Fatalf("Remove read-only rootfs: %v", err)
	}
	if _, serr := os.Stat(filepath.Join(storeDir, imgDigest.Hex)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("image dir survived Remove: %v", serr)
	}
}

func TestStoreFindMatchesFindByRefNewestConverted(t *testing.T) {
	dir := t.TempDir()
	store := &Store{Dir: dir}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	writeStored := func(ref, hexDig string, convertedAt, usedAt time.Time) {
		imgDir := filepath.Join(dir, hexDig)
		if err := os.MkdirAll(imgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(imgDir, "rootfs.img"), []byte("img"), 0o600); err != nil {
			t.Fatal(err)
		}
		rec := api.ImageRecord{
			Ref:            ref,
			Digest:         "sha256:" + hexDig,
			PlatformDigest: "sha256:" + hexDig,
			Arch:           "amd64",
			ConvertedAt:    convertedAt,
			UsedAt:         usedAt,
		}
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(imgDir, "image.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	oldHex := strings.Repeat("a", 64)
	newHex := strings.Repeat("b", 64)
	// Older conversion was used more recently than its newer replacement.
	writeStored("example.com/dev:latest", oldHex, now.Add(-2*time.Hour), now.Add(-1*time.Minute))
	writeStored("example.com/dev:latest", newHex, now.Add(-1*time.Hour), now.Add(-1*time.Hour))

	findRec, _, err := store.Find("example.com/dev:latest", "amd64")
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	refRec, _, err := store.FindByRef("example.com/dev:latest", "amd64")
	if err != nil {
		t.Fatalf("FindByRef: %v", err)
	}
	if findRec.PlatformDigest != "sha256:"+newHex || findRec.PlatformDigest != refRec.PlatformDigest {
		t.Fatalf("Find=%s FindByRef=%s, want both sha256:%s", findRec.PlatformDigest, refRec.PlatformDigest, newHex)
	}

	// Short Docker library references still resolve to docker.io/library/<ref> by newest ConvertedAt.
	libOld := strings.Repeat("c", 64)
	libNew := strings.Repeat("d", 64)
	writeStored("docker.io/library/ubuntu:24.04", libOld, now.Add(-3*time.Hour), now)
	writeStored("docker.io/library/ubuntu:24.04", libNew, now.Add(-30*time.Minute), now.Add(-2*time.Hour))
	gotLib, _, err := store.Find("ubuntu:24.04", "amd64")
	if err != nil || gotLib.PlatformDigest != "sha256:"+libNew {
		t.Fatalf("Find(ubuntu:24.04) = (%s, %v), want sha256:%s", gotLib.PlatformDigest, err, libNew)
	}
}

func TestExtractRootfsSkipsHardLinkToFIFOAndRollsBackOnSwapError(t *testing.T) {
	// 1. A tar with a FIFO and a hard link to that FIFO passes FilterTar and must also extract cleanly.
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, hdr := range []*tar.Header{
		{Name: "var/run", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "var/run/a.fifo", Typeflag: tar.TypeFifo, Mode: 0o644},
		{Name: "var/run/b.fifo", Typeflag: tar.TypeLink, Linkname: "var/run/a.fifo"},
		{Name: "etc/hello.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 5},
	} {
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte("world")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	var filtered bytes.Buffer
	if _, err := FilterTar(&raw, &filtered, "test:fifo", Limits{}); err != nil {
		t.Fatalf("FilterTar: %v", err)
	}
	dest := filepath.Join(t.TempDir(), "rootfs")
	if _, err := ExtractRootfs(&filtered, "test:fifo", dest, Limits{}); err != nil {
		t.Fatalf("ExtractRootfs with hard-linked FIFO failed: %v", err)
	}
	t.Cleanup(func() { _ = RemoveTree(dest) })
	got, err := os.ReadFile(filepath.Join(dest, "etc", "hello.txt"))
	if err != nil || string(got) != "world" {
		t.Fatalf("extracted etc/hello.txt = %q (%v), want world", string(got), err)
	}

	// 2. replaceDirWithRollback preserves prior destDir when renaming stage fails.
	missingStage := filepath.Join(filepath.Dir(dest), "does-not-exist-stage")
	if err := replaceDirWithRollback(missingStage, dest, true); err == nil {
		t.Fatal("replaceDirWithRollback succeeded with missing stage")
	}
	got, err = os.ReadFile(filepath.Join(dest, "etc", "hello.txt"))
	if err != nil || string(got) != "world" {
		t.Fatalf("prior rootfs lost after failed swap: %q (%v)", string(got), err)
	}
}
