//go:build linux

// Package imagetest builds hermetic, self-contained, read-only Linux rootfs
// trees for offline tests of process and gVisor walls. Only tests import it.
package imagetest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/testhome"
)

// CoreTools is the minimal tool set used by supervisor integration tests.
var CoreTools = []string{
	"sh", "env", "cat", "grep", "id", "pwd", "sleep", "true", "false",
	"ls", "mkdir", "rm", "touch", "head", "tail", "sed", "tr", "chmod",
	"cp", "mv", "uname", "date", "awk", "sha256sum", "ldconfig",
}

var (
	cacheMu    sync.Mutex
	cacheBase  string
	cachedRoot = map[string]string{}
)

// Cleanup removes any process-scoped cached test rootfs directories.
func Cleanup() {
	cacheMu.Lock()
	base := cacheBase
	cacheBase = ""
	cachedRoot = map[string]string{}
	cacheMu.Unlock()
	if base != "" {
		_ = image.RemoveTree(base)
	}
}

// SharedRootfs returns a process-cached, sealed read-only Linux rootfs
// containing tools (plus any extra ELF binaries whose shared libraries should
// be copied into the rootfs). When TestMain has isolated the test binary via
// testhome (or hosttest.Main), the cache base is registered with
// testhome.OnExit so it is always removed when the binary exits; otherwise
// SharedRootfs falls back to BuildRootfs inside t.TempDir() so no test binary
// can leak a process-wide cache folder.
func SharedRootfs(t testing.TB, tools []string, extraELFs ...string) string {
	t.Helper()
	if !testhome.Active() {
		return BuildRootfs(t, tools, extraELFs...)
	}
	key := cacheKey(tools, extraELFs)
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if dir, ok := cachedRoot[key]; ok {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			return dir
		}
	}
	if cacheBase == "" {
		base, err := os.MkdirTemp("", brand.Name+"-testrootfs-*")
		if err != nil {
			t.Fatalf("imagetest: create cache base: %v", err)
		}
		cacheBase = base
		testhome.OnExit(Cleanup)
	}
	dir := filepath.Join(cacheBase, "r-"+shortKey(key))
	if err := buildRootfsInto(dir, tools, extraELFs); err != nil {
		t.Fatalf("imagetest: build shared rootfs: %v", err)
	}
	cachedRoot[key] = dir
	return dir
}

// BuildRootfs creates a sealed read-only Linux rootfs inside t.TempDir() and
// registers cleanup before t.TempDir() tears down.
func BuildRootfs(t testing.TB, tools []string, extraELFs ...string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "rootfs")
	t.Cleanup(func() { _ = image.RemoveTree(dir) })
	if err := buildRootfsInto(dir, tools, extraELFs); err != nil {
		t.Fatalf("imagetest: build rootfs: %v", err)
	}
	return dir
}

// SeedStore installs a read-only test rootfs into storeDir under the current
// architecture's pinned default platform digest, writing image.json, rootfs.img
// and rootfs.json so host.New and Store.EnsureRootfs work offline in tests.
func SeedStore(t testing.TB, storeDir string, tools []string, extraELFs ...string) (api.ImageRecord, string) {
	t.Helper()
	dp, err := image.DefaultForArch(runtime.GOARCH)
	if err != nil {
		t.Fatalf("imagetest: default arch: %v", err)
	}
	platHex := strings.TrimPrefix(dp.PlatformDigest, "sha256:")
	imgDir := filepath.Join(storeDir, platHex)
	rfDir := filepath.Join(imgDir, "rootfs")
	t.Cleanup(func() { _ = image.RemoveTree(imgDir) })

	if err := os.MkdirAll(imgDir, 0o700); err != nil {
		t.Fatalf("imagetest: mkdir %s: %v", imgDir, err)
	}
	if err := os.WriteFile(filepath.Join(imgDir, "rootfs.img"), []byte("test-ext4-stub"), 0o444); err != nil {
		t.Fatalf("imagetest: write rootfs.img: %v", err)
	}
	srcRoot := SharedRootfs(t, tools, extraELFs...)
	if err := cloneReadOnlyTree(srcRoot, rfDir); err != nil {
		t.Fatalf("imagetest: clone rootfs into store: %v", err)
	}

	now := time.Now().UTC()
	rec := api.ImageRecord{
		Ref:            image.DefaultRef,
		Digest:         image.DefaultDigest,
		PlatformDigest: dp.PlatformDigest,
		Arch:           runtime.GOARCH,
		RootHash:       dp.RootHash,
		DataBlocks:     dp.DataBlocks,
		Size:           14,
		ConvertedAt:    now,
		UsedAt:         now,
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	if err := os.WriteFile(filepath.Join(imgDir, "image.json"), append(b, '\n'), 0o600); err != nil {
		t.Fatalf("imagetest: write image.json: %v", err)
	}
	rfRec := image.RootfsRecord{
		PlatformDigest: dp.PlatformDigest,
		RootHash:       dp.RootHash,
		TarSHA256:      strings.Repeat("0", 64),
		Entries:        1,
		Bytes:          1,
		ExtractedAt:    now,
	}
	rb, _ := json.MarshalIndent(rfRec, "", "  ")
	if err := os.WriteFile(filepath.Join(imgDir, "rootfs.json"), append(rb, '\n'), 0o600); err != nil {
		t.Fatalf("imagetest: write rootfs.json: %v", err)
	}
	return rec, rfDir
}

func buildRootfsInto(dest string, tools, extraELFs []string) error {
	stage := dest + ".stage"
	_ = image.RemoveTree(stage)
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return err
	}
	defer func() { _ = image.RemoveTree(stage) }()

	if err := initRootfsSkeleton(stage); err != nil {
		return err
	}
	copied := map[string]bool{}
	elfQueue, err := copyToolsIntoStage(stage, tools, extraELFs, copied)
	if err != nil {
		return err
	}
	if err := copyEtcMetadataIntoStage(stage, copied); err != nil {
		return err
	}
	if err := copySharedLibs(stage, elfQueue, copied); err != nil {
		return err
	}
	if err := sealDirReadOnly(stage); err != nil {
		return err
	}
	_ = image.RemoveTree(dest)
	return os.Rename(stage, dest)
}

func initRootfsSkeleton(stage string) error {
	// Standard usrmerge layout matching Debian Trixie / buildpack-deps.
	for _, d := range []string{
		"usr/bin", "usr/sbin", "usr/lib", "usr/lib64", "usr/local/bin",
		"etc", "etc/ssl/certs", "proc", "dev", "sys", "tmp", "var", "var/tmp",
		"run", "home", "home/agent", "work", "mnt",
		"opt", "opt/" + brand.Name, "opt/" + brand.Name + "/bin", "opt/agents",
	} {
		if err := os.MkdirAll(filepath.Join(stage, filepath.FromSlash(d)), 0o755); err != nil {
			return err
		}
	}
	for link, target := range map[string]string{
		"bin":   "usr/bin",
		"sbin":  "usr/sbin",
		"lib":   "usr/lib",
		"lib64": "usr/lib64",
	} {
		if err := os.Symlink(target, filepath.Join(stage, link)); err != nil {
			return err
		}
	}
	return nil
}

func copyToolsIntoStage(stage string, tools, extraELFs []string, copied map[string]bool) ([]string, error) {
	var elfQueue []string
	addELF := func(p string) {
		if p == "" {
			return
		}
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p = real
		}
		if !copied["elf:"+p] {
			copied["elf:"+p] = true
			elfQueue = append(elfQueue, p)
		}
	}

	var wantPython, wantGit bool
	for _, name := range tools {
		wantPython = wantPython || name == "python3"
		wantGit = wantGit || name == "git"
		p, err := lookTool(name)
		if err != nil {
			continue
		}
		real := p
		if resolved, rerr := filepath.EvalSymlinks(p); rerr == nil {
			real = resolved
		}
		destRel := mapSystemPath(p)
		if err := copyFileToStage(stage, real, destRel, copied); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(destRel, "usr/bin/") && name != "ldconfig" {
			_ = copyFileToStage(stage, real, "usr/bin/"+name, copied)
		}
		addELF(real)
	}
	for _, p := range extraELFs {
		addELF(p)
	}
	if wantPython {
		if err := copyPythonStdlib(stage, copied, addELF); err != nil {
			return nil, err
		}
	}
	if wantGit {
		if err := copyGitCore(stage, copied, addELF); err != nil {
			return nil, err
		}
	}
	return elfQueue, nil
}

func copyEtcMetadataIntoStage(stage string, copied map[string]bool) error {
	for _, etcPath := range []string{
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/ld.so.cache",
		"/etc/ld.so.conf",
		"/etc/nsswitch.conf",
		"/etc/os-release",
		"/usr/lib/os-release",
		"/etc/protocols",
		"/etc/services",
	} {
		if fi, err := os.Stat(etcPath); err == nil && fi.Mode().IsRegular() {
			if err := copyFileToStage(stage, etcPath, mapSystemPath(etcPath), copied); err != nil {
				return err
			}
		}
	}
	for _, name := range []string{"etc/passwd", "etc/group", "etc/hosts", "etc/resolv.conf"} {
		if err := os.WriteFile(filepath.Join(stage, filepath.FromSlash(name)), nil, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func cacheKey(tools, extraELFs []string) string {
	a := slices.Clone(tools)
	b := slices.Clone(extraELFs)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, ",") + "|" + strings.Join(b, ",")
}

func shortKey(k string) string {
	var h uint64 = 14695981039346656037
	for i := range len(k) {
		h ^= uint64(k[i])
		h *= 1099511628211
	}
	const hexDigits = "0123456789abcdef"
	var buf [16]byte
	for i := 15; i >= 0; i-- {
		buf[i] = hexDigits[h&0xf]
		h >>= 4
	}
	return string(buf[:])
}
