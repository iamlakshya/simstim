package image

import (
	"archive/tar"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"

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
