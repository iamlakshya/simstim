package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supply/launch"
)

func TestNitroUdevSharedRulesCreatesMissingConcurrentAndRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
	}
	root := t.TempDir()
	udevDir := filepath.Join(root, "etc", "udev", "rules.d")
	if err := os.MkdirAll(udevDir, 0o755); err != nil {
		t.Fatal(err)
	}
	devDir := filepath.Join(root, "dev")
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devDir, "nitro_enclaves"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rulesFile := filepath.Join(udevDir, "50-"+brand.Name+"-nitro.rules")

	// Extract just the Nitro udev locked block from SlotsRootStep and buildNitroUdevStep.
	slotsStep, err := SlotsRootStep("alice")
	if err != nil {
		t.Fatal(err)
	}
	// Find the Nitro udev subshell inside SlotsRootStep by exercising the helper directly
	// and verifying the generated SlotsRootStep contains the create-when-missing pattern.
	if !strings.Contains(slotsStep.Command, `if [ -f "$_rules" ]; then cp "$_rules" "$_tmp"; else : > "$_tmp"; fi`) {
		t.Fatalf("SlotsRootStep does not create missing udev rules file:\n%s", slotsStep.Command)
	}

	rewrite := func(sc string) string {
		sc = "set -eu\n" + sc
		sc = strings.ReplaceAll(sc, "/etc/udev/rules.d", udevDir)
		sc = strings.ReplaceAll(sc, "/dev/nitro_enclaves", filepath.Join(devDir, "nitro_enclaves"))
		sc = strings.ReplaceAll(sc, "chown root:root ", "true ")
		return sc
	}
	runSh := func(sc string) error {
		cmd := exec.Command("sh")
		cmd.Stdin = strings.NewReader(rewrite(sc))
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}

	// 1. Concurrent nitro-udev applies across 6 distinct users must not lose any user's line.
	users := []string{"alice", "bob", "carol", "dave", "erin", "frank"}
	var wg sync.WaitGroup
	errCh := make(chan error, len(users))
	for _, u := range users {
		wg.Add(1)
		go func(user string) {
			defer wg.Done()
			st := buildNitroUdevStep(user)
			errCh <- runSh(st.Command)
		}(u)
	}
	wg.Wait()
	close(errCh)
	for rerr := range errCh {
		if rerr != nil {
			t.Fatalf("concurrent nitro-udev apply failed: %v", rerr)
		}
	}
	got, err := os.ReadFile(rulesFile)
	if err != nil {
		t.Fatalf("read rules file: %v", err)
	}
	for _, u := range users {
		if !strings.Contains(string(got), "u:"+u+":rw") {
			t.Fatalf("lost user %s during concurrent nitro-udev apply:\n%s", u, got)
		}
	}

	// 2. Symlink at rulesFile must be refused by nitro-udev.
	if err := os.Remove(rulesFile); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "elsewhere")
	if err := os.WriteFile(target, []byte("untouched\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, rulesFile); err != nil {
		t.Fatal(err)
	}
	if err := runSh(buildNitroUdevStep("alice").Command); err == nil {
		t.Fatal("nitro-udev accepted symlinked rules file, want failure")
	}
	if raw, _ := os.ReadFile(target); string(raw) != "untouched\n" {
		t.Fatalf("symlink target was modified: %q", raw)
	}

	// 3. mkdir fallback (without flock on PATH): a timed-out waiter must fail
	// without deleting an existing holder's lock directory, and a symlinked
	// lock directory must be refused.
	if err := os.Remove(rulesFile); err != nil {
		t.Fatal(err)
	}
	noFlockBin := filepath.Join(root, "noflock-bin")
	if err := os.MkdirAll(noFlockBin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"sh", "mkdir", "rmdir", "rm", "cp", "mv", "grep", "mktemp", "chmod", "dirname", "true"} {
		if p, lerr := exec.LookPath(tool); lerr == nil {
			if err := os.Symlink(p, filepath.Join(noFlockBin, tool)); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Fast no-op sleep so the 300-iteration timeout loop completes quickly.
	if err := os.WriteFile(filepath.Join(noFlockBin, "sleep"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runNoFlock := func(sc string) error {
		cmd := exec.Command(filepath.Join(noFlockBin, "sh"))
		cmd.Env = []string{"PATH=" + noFlockBin}
		cmd.Stdin = strings.NewReader(rewrite(sc))
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}

	lockDir := rulesFile + ".lock.d"
	if err := os.Mkdir(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := runNoFlock(buildNitroUdevStep("alice").Command); err == nil {
		t.Fatal("nitro-udev mkdir fallback succeeded while lock directory was held")
	}
	if fi, serr := os.Lstat(lockDir); serr != nil || !fi.IsDir() {
		t.Fatalf("timed-out waiter removed or corrupted active writer's lock directory: fi=%v err=%v", fi, serr)
	}
	if err := os.Remove(lockDir); err != nil {
		t.Fatal(err)
	}

	// Symlinked .lock.d must also be refused without touching its target.
	symTarget := filepath.Join(root, "lock-sym-target")
	if err := os.Mkdir(symTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(symTarget, lockDir); err != nil {
		t.Fatal(err)
	}
	if err := runNoFlock(buildNitroUdevStep("alice").Command); err == nil {
		t.Fatal("nitro-udev accepted symlinked .lock.d, want failure")
	}
	if fi, serr := os.Lstat(lockDir); serr != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlinked .lock.d was modified: fi=%v err=%v", fi, serr)
	}
	if err := os.Remove(lockDir); err != nil {
		t.Fatal(err)
	}
	// Once free, mkdir fallback acquires, writes rules, and releases lockDir cleanly.
	if err := runNoFlock(buildNitroUdevStep("alice").Command); err != nil {
		t.Fatalf("nitro-udev mkdir fallback when unlocked failed: %v", err)
	}
	if _, serr := os.Lstat(lockDir); !os.IsNotExist(serr) {
		t.Fatalf("mkdir fallback leaked lockDir after normal exit: %v", serr)
	}
}

func TestSlotSuffixListMatchesSlotCount(t *testing.T) {
	t.Parallel()
	fields := strings.Fields(slotSuffixList(launch.SlotCount))
	if len(fields) != launch.SlotCount {
		t.Fatalf("len(slotSuffixList) = %d, want %d", len(fields), launch.SlotCount)
	}
	wantLast := fmt.Sprintf("%02d", launch.SlotCount-1)
	if fields[0] != "00" || fields[len(fields)-1] != wantLast {
		t.Fatalf("slotSuffixList bounds = (%q, %q), want (00, %q)", fields[0], fields[len(fields)-1], wantLast)
	}
	if got := slotSuffixList(3); got != "00 01 02" {
		t.Fatalf("slotSuffixList(3) = %q, want '00 01 02'", got)
	}
}

func TestSemverRejectsLeadingZeroAndHandlesHugePrereleaseNumbers(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"1.0.0-01", "v1.0.0-01", "1.0.0-rc.01"} {
		if _, _, err := NormalizeReleaseTag(bad); err == nil {
			t.Fatalf("NormalizeReleaseTag(%q) succeeded, want error for leading-zero numeric prerelease", bad)
		}
	}
	if _, ok := CompareSemver("1.0.0-01", "1.0.0-1"); ok {
		t.Fatal("CompareSemver accepted leading-zero numeric prerelease")
	}
	c, ok := CompareSemver("v1.0.0-99999999999999999999999", "v1.0.0-100000000000000000000000")
	if !ok || c != -1 {
		t.Fatalf("CompareSemver huge numeric prereleases = (%d, %v), want (-1, true)", c, ok)
	}
}

func TestTokenStreamFilterCapsPendingAndWrapBuffers(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	f := NewTokenStreamFilter("sk-ant-oat01-", &out)

	// 1. Prefix first byte followed by 4 KiB of ANSI CSI escapes must flush instead of growing pending unboundedly.
	_, _ = f.Write([]byte("s"))
	esc := bytes.Repeat([]byte("\x1b[31m"), 1024)
	_, _ = f.Write(esc)
	f.mu.Lock()
	pendingLen := len(f.pending)
	f.mu.Unlock()
	if pendingLen > maxPendingPrefixBytes {
		t.Fatalf("pending grew to %d bytes, want <= %d", pendingLen, maxPendingPrefixBytes)
	}

	// 2. Valid token followed by newline and 4 KiB of token chars must exit stateWrap immediately
	// while still capturing the token and keeping wrap buffers bounded.
	tok := "sk-ant-oat01-" + strings.Repeat("A", 32)
	_, _ = f.Write([]byte(tok + "\n"))
	_, _ = f.Write(bytes.Repeat([]byte("B"), 4096))
	f.mu.Lock()
	state := f.state
	wrapRawLen := len(f.wrapRaw)
	wrapVisLen := len(f.wrapVis)
	f.mu.Unlock()
	if state != stateScan {
		t.Fatalf("state after oversized wrap line = %v, want stateScan", state)
	}
	if wrapRawLen > maxWrapRawBytes || wrapVisLen > maxTokenTotalLen {
		t.Fatalf("wrap buffers exceeded caps: raw=%d vis=%d", wrapRawLen, wrapVisLen)
	}
	f.Flush()
	gotTok, ok := f.Token()
	if !ok || string(gotTok) != tok {
		t.Fatalf("captured token = (%q, %v), want (%q, true)", gotTok, ok, tok)
	}
}

func TestResolveWallByNamePropagatesInvalidProbeLevel(t *testing.T) {
	t.Parallel()
	_, err := ResolveWallByName(Host{Name: "box"}, DefaultSettings(), "", false, func() (string, error) {
		return "bogus-wall", nil
	})
	if err == nil || !strings.Contains(err.Error(), "bogus-wall") {
		t.Fatalf("ResolveWallByName invalid probe = %v, want error mentioning bogus-wall", err)
	}
}

func TestDeliverRuntimeSkipsPollingWhenOutNilAndUpgradeVerifiesOnce(t *testing.T) {
	t.Parallel()
	payload := []byte("fake-vmm-binary")
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := &Conn{
		Host:     Host{Name: "box"},
		Features: []string{"runtime"},
		stdin:    inW,
		w:        proto.NewWriter(inW),
		pending:  map[uint64]chan proto.Response{},
		stream:   make(chan proto.Frame, 16),
		done:     make(chan struct{}),
	}
	var statusCalls atomic.Int32
	go func() {
		defer outW.Close()
		r, w := bufio.NewReader(inR), proto.NewWriter(outW)
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			if f.Type != proto.TRequest {
				continue
			}
			var req proto.Request
			_ = json.Unmarshal(f.Payload, &req)
			switch req.Op {
			case api.OpRuntimeStatus:
				statusCalls.Add(1)
				res, _ := json.Marshal(api.RuntimeStatusResult{Files: map[string]int64{}})
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			case api.OpRuntimeFetch:
				// Sleep past PollInterval to confirm no background polling fires when Out == nil.
				time.Sleep(80 * time.Millisecond)
				res, _ := json.Marshal(api.RuntimeInstallResult{
					Installed: []api.RuntimeInstalledFile{{Name: "cloud-hypervisor", SHA256: wantHex, Size: int64(len(payload))}},
				})
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			default:
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage("{}")})
			}
		}
	}()
	go c.readLoop(bufio.NewReader(outR))
	t.Cleanup(func() {
		_ = inW.Close()
		<-c.done
	})

	manifest := api.RuntimeManifest{
		Release: "v1.0.0",
		Runtime: "rt-1.0.0",
		Items: []api.RuntimeAsset{{
			Kind: "vmm", Name: "cloud-hypervisor", Arch: "amd64",
			SHA256: wantHex, Size: int64(len(payload)), URL: "https://example.invalid/vmm",
		}},
	}
	res, err := UpgradeRuntimeOnUse(context.Background(), c, UpgradeRuntimeOptions{
		Host:      Host{Name: "box"},
		WallLevel: api.LevelMicroVM,
		Arch:      "amd64",
		Manifest:  manifest,
		EnsureOptions: EnsureRuntimeOptions{
			Mode:         api.ImagesFetchHost,
			PollInterval: 10 * time.Millisecond,
		},
	})
	if err != nil || !res.Upgraded {
		t.Fatalf("UpgradeRuntimeOnUse = (%+v, %v), want Upgraded=true", res, err)
	}
	if got := statusCalls.Load(); got != 1 {
		t.Fatalf("runtime.status called %d times, want 1 (no redundant verify and no polling when Out==nil)", got)
	}
}
