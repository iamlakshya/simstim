package host

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestResolveWallRootfsVerifiesStoreAndFailsClosed(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Cleanup(func() { _ = image.RemoveTree(paths.ImagesDir()) })

	// 1. Missing manifest or missing Image field fails closed.
	if _, err := ResolveWallRootfs(nil); err == nil {
		t.Fatal("ResolveWallRootfs(nil) succeeded, want error")
	}
	if _, err := ResolveWallRootfs(&Manifest{ID: "abcd2345"}); err == nil || !strings.Contains(err.Error(), "no pinned image") {
		t.Fatalf("ResolveWallRootfs(no image) = %v, want missing pinned image error", err)
	}

	// 2. Seed a valid store entry with matching RootHash and rootfs/.
	platHex := strings.Repeat("a", 64)
	platDigest := "sha256:" + platHex
	rootHash := strings.Repeat("b", 64)
	imgDir := filepath.Join(paths.ImagesDir(), platHex)
	rfDir := filepath.Join(imgDir, "rootfs")
	if err := os.MkdirAll(filepath.Join(rfDir, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rfDir, "usr", "bin", "mytool"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imgDir, "rootfs.img"), []byte("ext4-stub"), 0o444); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rec := api.ImageRecord{
		Ref:            "example.test/dev:v1",
		Digest:         "sha256:" + strings.Repeat("c", 64),
		PlatformDigest: platDigest,
		Arch:           runtime.GOARCH,
		RootHash:       rootHash,
		ConvertedAt:    now,
		UsedAt:         now,
	}
	b, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(imgDir, "image.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	rfRec := image.RootfsRecord{
		PlatformDigest: platDigest,
		RootHash:       rootHash,
		TarSHA256:      strings.Repeat("d", 64),
		Entries:        1,
		Bytes:          10,
		ExtractedAt:    now,
	}
	rb, _ := json.Marshal(rfRec)
	if err := os.WriteFile(filepath.Join(imgDir, "rootfs.json"), rb, 0o600); err != nil {
		t.Fatal(err)
	}

	m := &Manifest{
		ID: "abcd2345",
		Image: &ManifestImage{
			Ref:            rec.Ref,
			Digest:         rec.Digest,
			PlatformDigest: platDigest,
			RootHash:       rootHash,
		},
	}
	got, err := ResolveWallRootfs(m)
	if err != nil {
		t.Fatalf("ResolveWallRootfs(valid) failed: %v", err)
	}
	if got != rfDir {
		t.Fatalf("ResolveWallRootfs = %q, want %q", got, rfDir)
	}

	// 3. Tampered manifest RootHash fails closed.
	bad := &Manifest{
		ID: "abcd2345",
		Image: &ManifestImage{
			PlatformDigest: platDigest,
			RootHash:       strings.Repeat("f", 64),
		},
	}
	if _, err := ResolveWallRootfs(bad); err == nil || !strings.Contains(err.Error(), "root hash") {
		t.Fatalf("ResolveWallRootfs(tampered hash) = %v, want root hash mismatch error", err)
	}

	// 3b. Empty root_hash in rootfs.json fails closed when an expected root hash is present.
	emptyRF := rfRec
	emptyRF.RootHash = ""
	emptyRFBytes, _ := json.Marshal(emptyRF)
	if err := os.WriteFile(filepath.Join(imgDir, "rootfs.json"), emptyRFBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveWallRootfs(m); err == nil || !strings.Contains(err.Error(), "root hash") {
		t.Fatalf("ResolveWallRootfs(empty rootfs.json root_hash) = %v, want root hash mismatch error", err)
	}
	if _, _, err := ImageStore().EnsureRootfs(context.Background(), image.PullRequest{
		Ref:              rec.Ref,
		Arch:             runtime.GOARCH,
		ExpectedRootHash: rootHash,
	}); err == nil || !strings.Contains(err.Error(), "root hash") {
		t.Fatalf("EnsureRootfs(empty rootfs.json root_hash) = %v, want root hash mismatch error", err)
	}
	// Restore valid rootfs.json and clear image.json root_hash; must also fail closed.
	if err := os.WriteFile(filepath.Join(imgDir, "rootfs.json"), rb, 0o600); err != nil {
		t.Fatal(err)
	}
	emptyImg := rec
	emptyImg.RootHash = ""
	emptyImgBytes, _ := json.Marshal(emptyImg)
	if err := os.WriteFile(filepath.Join(imgDir, "image.json"), emptyImgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveWallRootfs(m); err == nil || !strings.Contains(err.Error(), "root hash") {
		t.Fatalf("ResolveWallRootfs(empty image.json root_hash) = %v, want root hash mismatch error", err)
	}
	if _, _, err := ImageStore().EnsureRootfs(context.Background(), image.PullRequest{
		Ref:              rec.Ref,
		Arch:             runtime.GOARCH,
		ExpectedRootHash: rootHash,
	}); err == nil || !strings.Contains(err.Error(), "root hash") {
		t.Fatalf("EnsureRootfs(empty image.json root_hash) = %v, want root hash mismatch error", err)
	}
	if err := os.WriteFile(filepath.Join(imgDir, "image.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Missing rootfs/ fails closed.
	if err := os.RemoveAll(rfDir); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveWallRootfs(m); err == nil {
		t.Fatal("ResolveWallRootfs(removed rootfs) succeeded, want error")
	}
}

func TestResolveInRootfsAndFillWallInfoDigest(t *testing.T) {
	rf := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rf, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", filepath.Join(rf, "bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rf, "usr", "bin", "sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rf, "usr", "bin", "notexec"), []byte("text\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got, ok := resolveInRootfs(rf, "/bin/sh"); !ok || got != "/bin/sh" {
		t.Fatalf("resolveInRootfs(/bin/sh) = (%q, %v), want (/bin/sh, true)", got, ok)
	}
	if got, ok := resolveInRootfs(rf, "sh"); !ok || got != "/usr/bin/sh" {
		t.Fatalf("resolveInRootfs(sh) = (%q, %v), want (/usr/bin/sh, true)", got, ok)
	}
	if _, ok := resolveInRootfs(rf, "notexec"); ok {
		t.Fatal("resolveInRootfs(notexec) matched non-executable file")
	}
	if _, ok := resolveInRootfs(rf, "ls"); ok {
		t.Fatal("resolveInRootfs(ls) leaked host binary instead of checking rootfs only")
	}
	if got := resolveSandboxShell("", rf); got != "/bin/sh" {
		t.Fatalf("resolveSandboxShell('', rf without bash) = %q, want /bin/sh", got)
	}
	if got := resolveSandboxShell("/bin/zsh", rf); got != "/bin/zsh" {
		t.Fatalf("resolveSandboxShell(explicit /bin/zsh, rf) = %q, want /bin/zsh", got)
	}
	if err := os.WriteFile(filepath.Join(rf, "usr", "bin", "bash"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := resolveSandboxShell("", rf); got != "/bin/bash" {
		t.Fatalf("resolveSandboxShell('', rf with bash) = %q, want /bin/bash", got)
	}

	// fillWallInfo populates Image and ImageDigest from Manifest.Image.
	m := &Manifest{
		ID: "abcd2345",
		Image: &ManifestImage{
			Ref:            image.DefaultRef,
			Digest:         image.DefaultDigest,
			PlatformDigest: "sha256:" + strings.Repeat("1", 64),
			RootHash:       strings.Repeat("2", 64),
		},
		Wall: &WallRecord{
			Level:  "process",
			Driver: "process",
		},
	}
	info := infoFrom(m, false)
	if info.Wall == nil || info.Wall.Image != image.DefaultRef || info.Wall.ImageDigest != m.Image.PlatformDigest {
		t.Fatalf("infoFrom Wall = %+v, want Image=%q ImageDigest=%q", info.Wall, image.DefaultRef, m.Image.PlatformDigest)
	}

	// checkWalledSettings allows --image on process/gvisor/microvm and refuses it on none/plain.
	for _, w := range []string{"process", "gvisor", "microvm"} {
		if _, err := checkWalledSettings(NewArgs{Wall: w, Image: "debian:trixie"}); err != nil {
			t.Errorf("checkWalledSettings(wall=%s, image) unexpected error: %v", w, err)
		}
	}
	for _, w := range []string{"none", "plain"} {
		_, err := checkWalledSettings(NewArgs{Wall: w, Image: "debian:trixie"})
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "image_wall" || pe.Hint == "" {
			t.Errorf("checkWalledSettings(wall=%s, image) = %#v, want image_wall with hint", w, err)
		}
	}
}

func TestSandboxedShellUsesImageShellAndIgnoresHostLoginShell(t *testing.T) {
	// Point host SHELL at a host-only shell that is not in the session image.
	t.Setenv("SHELL", "/usr/bin/fish")

	// 1. processAgentArgv never leaks host LoginShell(); uses a.Shell or /bin/sh.
	shellAgent, ok := agents.Find("shell")
	if !ok {
		t.Fatal("shell agent not found")
	}
	gotDefault, _, _ := processAgentArgv([]string{"$SHELL"}, NewArgs{}, shellAgent, true, false, "/run/bin/hook")
	if len(gotDefault) != 1 || gotDefault[0] != "/bin/sh" {
		t.Fatalf("processAgentArgv($SHELL, no a.Shell) = %v, want [/bin/sh]", gotDefault)
	}
	gotPref, _, _ := processAgentArgv([]string{"$SHELL"}, NewArgs{Shell: "/bin/zsh"}, shellAgent, true, false, "/run/bin/hook")
	if len(gotPref) != 1 || gotPref[0] != "/bin/zsh" {
		t.Fatalf("processAgentArgv($SHELL, a.Shell=/bin/zsh) = %v, want [/bin/zsh]", gotPref)
	}

	// 2. newSandboxedWalled expands "$SHELL" against the session image rootfs
	// (/bin/bash when present, /bin/sh otherwise, or explicit a.Shell).
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Cleanup(func() { _ = image.RemoveTree(paths.ImagesDir()) })

	rf := filepath.Join(tmp, "rootfs")
	if err := os.MkdirAll(filepath.Join(rf, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", filepath.Join(rf, "bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rf, "usr", "bin", "sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rf, "usr", "bin", "bash"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rf, "usr", "bin", "zsh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	origProbe := probeProcessWall
	probeProcessWall = func(context.Context) (bool, string, string, string) {
		return true, "0.12.0", "", ""
	}
	t.Cleanup(func() { probeProcessWall = origProbe })

	origEnsure := ensureWallRootfs
	ensureWallRootfs = func(context.Context, string) (api.ImageRecord, string, error) {
		return api.ImageRecord{
			Ref:            "example.test/dev:v1",
			Digest:         "sha256:" + strings.Repeat("1", 64),
			PlatformDigest: "sha256:" + strings.Repeat("2", 64),
			Arch:           runtime.GOARCH,
			RootHash:       strings.Repeat("3", 64),
		}, rf, nil
	}
	t.Cleanup(func() { ensureWallRootfs = origEnsure })

	// Default shell with /bin/bash in rootfs picks /bin/bash.
	infoBash, err := New(NewArgs{Name: "sh-bash", Agent: "shell", Wall: "process", DeferStart: true})
	if err != nil {
		t.Fatalf("New(shell, bash rootfs): %v", err)
	}
	mBash, err := LoadManifest(infoBash.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(mBash.Agent.Argv) == 0 || mBash.Agent.Argv[0] != "/bin/bash" {
		t.Fatalf("newSandboxedWalled shell argv (bash present) = %v, want /bin/bash", mBash.Agent.Argv)
	}

	// Explicit a.Shell overrides /bin/bash.
	infoZsh, err := New(NewArgs{Name: "sh-zsh", Agent: "shell", Wall: "process", Shell: "/bin/zsh", DeferStart: true})
	if err != nil {
		t.Fatalf("New(shell, a.Shell=/bin/zsh): %v", err)
	}
	mZsh, err := LoadManifest(infoZsh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(mZsh.Agent.Argv) == 0 || mZsh.Agent.Argv[0] != "/bin/zsh" {
		t.Fatalf("newSandboxedWalled shell argv (a.Shell=/bin/zsh) = %v, want /bin/zsh", mZsh.Agent.Argv)
	}

	// Without /bin/bash in rootfs, falls back to /bin/sh (never host /usr/bin/fish).
	if err := os.Remove(filepath.Join(rf, "usr", "bin", "bash")); err != nil {
		t.Fatal(err)
	}
	infoSh, err := New(NewArgs{Name: "sh-only", Agent: "shell", Wall: "process", DeferStart: true})
	if err != nil {
		t.Fatalf("New(shell, sh-only rootfs): %v", err)
	}
	mSh, err := LoadManifest(infoSh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(mSh.Agent.Argv) == 0 || mSh.Agent.Argv[0] != "/bin/sh" {
		t.Fatalf("newSandboxedWalled shell argv (sh-only) = %v, want /bin/sh", mSh.Agent.Argv)
	}
}

func TestResolvePinnedImageRejectsEmptyOrMismatchedRootHash(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Cleanup(func() { _ = image.RemoveTree(paths.ImagesDir()) })

	platHex := strings.Repeat("a", 64)
	platDigest := "sha256:" + platHex
	wantRoot := strings.Repeat("b", 64)
	imgDir := filepath.Join(paths.ImagesDir(), platHex)
	rfDir := filepath.Join(imgDir, "rootfs")
	if err := os.MkdirAll(filepath.Join(rfDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imgDir, "rootfs.img"), []byte("ext4-stub"), 0o444); err != nil {
		t.Fatal(err)
	}

	writeMeta := func(rootHash string) {
		t.Helper()
		now := time.Now().UTC()
		rec := api.ImageRecord{
			Ref:            "devtools",
			Digest:         platDigest,
			PlatformDigest: platDigest,
			Arch:           runtime.GOARCH,
			RootHash:       rootHash,
			ConvertedAt:    now,
			UsedAt:         now,
			Saved:          true,
		}
		b, _ := json.Marshal(rec)
		if err := os.WriteFile(filepath.Join(imgDir, "image.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		rfRec := image.RootfsRecord{
			PlatformDigest: platDigest,
			RootHash:       rootHash,
			TarSHA256:      strings.Repeat("d", 64),
			Entries:        1,
			Bytes:          10,
			ExtractedAt:    now,
		}
		rb, _ := json.Marshal(rfRec)
		if err := os.WriteFile(filepath.Join(imgDir, "rootfs.json"), rb, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	checkMismatch := func(t *testing.T, label string, err error) {
		t.Helper()
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != image.CodeRootMismatch {
			t.Fatalf("%s: got %T (%v), want proto.Error{Code:%s}", label, err, err, image.CodeRootMismatch)
		}
	}

	// 1. Matching root hash succeeds for both microvm and process/gvisor walls.
	writeMeta(wantRoot)
	if _, err := resolveMicroVMImagePinned("devtools", platDigest, wantRoot); err != nil {
		t.Fatalf("resolveMicroVMImagePinned(matching): %v", err)
	}
	if _, _, err := resolveSandboxedWallImage(NewArgs{Image: "devtools", ImageDigest: platDigest, ImageRootHash: wantRoot}); err != nil {
		t.Fatalf("resolveSandboxedWallImage(matching): %v", err)
	}

	// 2. Different expected root hash fails closed with image_root_mismatch.
	wrongRoot := strings.Repeat("f", 64)
	_, err := resolveMicroVMImagePinned("devtools", platDigest, wrongRoot)
	checkMismatch(t, "microvm mismatched root_hash", err)
	_, _, err = resolveSandboxedWallImage(NewArgs{Image: "devtools", ImageDigest: platDigest, ImageRootHash: wrongRoot})
	checkMismatch(t, "wall mismatched root_hash", err)

	// 3. Empty stored root_hash must NOT bypass expected root hash verification.
	writeMeta("")
	_, err = resolveMicroVMImagePinned("devtools", platDigest, wantRoot)
	checkMismatch(t, "microvm empty stored root_hash", err)
	_, _, err = resolveSandboxedWallImage(NewArgs{Image: "devtools", ImageDigest: platDigest, ImageRootHash: wantRoot})
	checkMismatch(t, "wall empty stored root_hash", err)
}

func TestResolveInRootfsAbsoluteSymlinksAndSafety(t *testing.T) {
	rf := t.TempDir()
	for _, dir := range []string{"usr/bin", "etc/alternatives"} {
		if err := os.MkdirAll(filepath.Join(rf, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(rf, "usr", "bin", "mawk"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Debian update-alternatives style chained absolute symlinks inside rootfs.
	if err := os.Symlink("/usr/bin/mawk", filepath.Join(rf, "etc", "alternatives", "awk")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/alternatives/awk", filepath.Join(rf, "usr", "bin", "awk")); err != nil {
		t.Fatal(err)
	}
	// Symlinked directory using an absolute guest target.
	if err := os.Symlink("/usr/bin", filepath.Join(rf, "bin")); err != nil {
		t.Fatal(err)
	}
	// Loop and escaping relative symlink must be rejected.
	if err := os.Symlink("/usr/bin/loopb", filepath.Join(rf, "usr", "bin", "loopa")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin/loopa", filepath.Join(rf, "usr", "bin", "loopb")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../../bin/sh", filepath.Join(rf, "usr", "bin", "escape")); err != nil {
		t.Fatal(err)
	}

	if got, ok := resolveInRootfs(rf, "awk"); !ok || got != "/usr/bin/awk" {
		t.Fatalf("resolveInRootfs(awk) = (%q, %v), want (/usr/bin/awk, true)", got, ok)
	}
	if got, ok := resolveInRootfs(rf, "/bin/awk"); !ok || got != "/bin/awk" {
		t.Fatalf("resolveInRootfs(/bin/awk) = (%q, %v), want (/bin/awk, true)", got, ok)
	}
	if _, ok := resolveInRootfs(rf, "loopa"); ok {
		t.Fatal("resolveInRootfs followed a symlink loop")
	}
	if _, ok := resolveInRootfs(rf, "escape"); ok {
		t.Fatal("resolveInRootfs followed a .. escaping symlink")
	}
}

func TestResolveMicroVMImageDefaultRequiresPinnedAndMapsNotFound(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	store := ImageStore()
	otherHex := strings.Repeat("a", 64)
	imgDir := filepath.Join(store.Dir, otherHex)
	if err := os.MkdirAll(imgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rec := api.ImageRecord{
		Ref:            "ghcr.io/example/unrelated:latest",
		Digest:         "sha256:" + otherHex,
		PlatformDigest: "sha256:" + otherHex,
		Arch:           runtime.GOARCH,
		ConvertedAt:    time.Now().UTC(),
		UsedAt:         time.Now().UTC(),
	}
	b, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(imgDir, "image.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imgDir, "rootfs.img"), []byte("img"), 0o444); err != nil {
		t.Fatal(err)
	}

	// Default and empty requests must NOT silently pick an unrelated MRU image.
	for _, ref := range []string{"", "default"} {
		_, err := resolveMicroVMImagePinned(ref, "", "")
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "image_missing" {
			t.Fatalf("resolveMicroVMImagePinned(%q) err = %v, want image_missing", ref, err)
		}
	}

	// Missing named microVM image maps consistently to image_missing (not raw not_found).
	_, err := resolveMicroVMImagePinned("ghcr.io/example/missing:v1", "", "")
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "image_missing" {
		t.Fatalf("resolveMicroVMImagePinned(missing named) err = %v, want image_missing", err)
	}
}

func TestResolveMicroVMImagePinnedChecksArchAndDockerHubShorthand(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	store := ImageStore()

	otherArch := "arm64"
	if runtime.GOARCH == "arm64" {
		otherArch = "amd64"
	}
	wrongHex := strings.Repeat("b", 64)
	wrongDir := filepath.Join(store.Dir, wrongHex)
	if err := os.MkdirAll(wrongDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wrongRec := api.ImageRecord{
		Ref:            "docker.io/library/debian:trixie",
		Digest:         "sha256:" + wrongHex,
		PlatformDigest: "sha256:" + wrongHex,
		Arch:           otherArch,
		ConvertedAt:    time.Now().UTC(),
		UsedAt:         time.Now().UTC(),
	}
	wb, _ := json.Marshal(wrongRec)
	if err := os.WriteFile(filepath.Join(wrongDir, "image.json"), wb, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wrongDir, "rootfs.img"), []byte("img"), 0o444); err != nil {
		t.Fatal(err)
	}

	// Wrong-arch digest must be rejected instead of accepted.
	if _, err := resolveMicroVMImagePinned("", "sha256:"+wrongHex, ""); err == nil {
		t.Fatal("resolveMicroVMImagePinned accepted wrong-arch digest")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "image_missing" {
			t.Fatalf("wrong-arch err = %v, want image_missing", err)
		}
	}

	// Matching-arch Docker Hub image resolves via shorthand ("debian:trixie").
	goodHex := strings.Repeat("c", 64)
	goodDir := filepath.Join(store.Dir, goodHex)
	if err := os.MkdirAll(goodDir, 0o755); err != nil {
		t.Fatal(err)
	}
	goodRec := api.ImageRecord{
		Ref:            "docker.io/library/debian:trixie",
		Digest:         "sha256:" + goodHex,
		PlatformDigest: "sha256:" + goodHex,
		Arch:           runtime.GOARCH,
		ConvertedAt:    time.Now().UTC(),
		UsedAt:         time.Now().UTC(),
	}
	gb, _ := json.Marshal(goodRec)
	if err := os.WriteFile(filepath.Join(goodDir, "image.json"), gb, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goodDir, "rootfs.img"), []byte("img"), 0o444); err != nil {
		t.Fatal(err)
	}

	got, err := resolveMicroVMImagePinned("debian:trixie", "", "")
	if err != nil {
		t.Fatalf("resolveMicroVMImagePinned(debian:trixie): %v", err)
	}
	if got.PlatformDigest != goodRec.PlatformDigest {
		t.Fatalf("resolved digest = %q, want %q", got.PlatformDigest, goodRec.PlatformDigest)
	}
}
