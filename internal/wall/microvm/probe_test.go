package microvm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/wall"
)

func TestDefaultRunCmdBoundsOutputAndKillsDescendants(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell script test")
	}
	dir := t.TempDir()
	noisy := filepath.Join(dir, "noisy")
	if err := os.WriteFile(noisy, []byte("#!/bin/sh\ndd if=/dev/zero bs=4096 count=40 2>/dev/null | tr '\\0' 'A'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := DefaultRunCmd(context.Background(), noisy)
	if err != nil {
		t.Fatalf("DefaultRunCmd(noisy): %v", err)
	}
	if len(out) > 64<<10 {
		t.Fatalf("DefaultRunCmd output len = %d, want <= %d", len(out), 64<<10)
	}

	hang := filepath.Join(dir, "hang")
	if err := os.WriteFile(hang, []byte("#!/bin/sh\n(sleep 20) &\nsleep 20\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := DefaultRunCmd(ctx, hang); err == nil {
		t.Fatal("DefaultRunCmd(hang) succeeded, want timeout error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("DefaultRunCmd(hang) blocked for %v past 150ms timeout", elapsed)
	}
}

func TestDetectVirtRejectsNonZeroExitWithOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell script test")
	}
	cases := []struct {
		name   string
		script string
		want   string
	}{
		{"detected", "#!/bin/sh\necho kvm\nexit 0\n", "kvm"},
		{"none_exit_1", "#!/bin/sh\necho none\nexit 1\n", ""},
		{"error_with_stdout", "#!/bin/sh\necho 'failed to read dmi'\nexit 2\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			p := filepath.Join(binDir, "systemd-detect-virt")
			if err := os.WriteFile(p, []byte(tc.script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", binDir)
			if got := DetectVirt(context.Background()); got != tc.want {
				t.Fatalf("DetectVirt = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestProbeKVMRuntimeItemsAndRecordToolsFact(t *testing.T) {
	p := wall.Probe{Facts: map[string]string{}}
	if ProbeKVM(&p, func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }, nil, nil, nil) {
		t.Fatal("ProbeKVM succeeded when /dev/kvm is missing")
	}
	if p.Facts["kvm"] != "absent" || p.Fix == "" {
		t.Fatalf("absent KVM probe = %+v", p)
	}

	tmp := t.TempDir()
	fakeDev := filepath.Join(tmp, "kvm")
	if err := os.WriteFile(fakeDev, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(fakeDev)
	if err != nil {
		t.Fatal(err)
	}

	p2 := wall.Probe{Facts: map[string]string{}}
	if ProbeKVM(&p2, func(string) (os.FileInfo, error) { return fi, nil }, func(string) error { return errors.New("permission denied") }, func(string) (string, error) { return "/usr/bin/setfacl", nil }, func() string { return "dev user" }) {
		t.Fatal("ProbeKVM succeeded when KVM access failed")
	}
	if !strings.Contains(p2.Fix, "'dev user'") {
		t.Fatalf("KVMAccessFix did not quote username: %q", p2.Fix)
	}

	// RecordToolsFact resolves content-keyed image matching helper + sibling shadow-vt.
	binDir := filepath.Join(tmp, "bin")
	toolsDir := filepath.Join(tmp, "tools")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(toolsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(binDir, brand.HostBinary)
	vt := filepath.Join(binDir, brand.VTBinary)
	if err := os.WriteFile(helper, []byte("helper-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vt, []byte("vt-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	helperSHA, _ := FileSHA256(helper)
	vtSHA, _ := FileSHA256(vt)
	wantTools := ToolsImagePathForInputs(toolsDir, helperSHA, vtSHA, brand.VTBinary, 0)
	if err := os.WriteFile(wantTools, []byte("img"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wantTools+".json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	p3 := wall.Probe{Facts: map[string]string{}}
	RecordToolsFact(&p3, os.Stat, func() (string, error) { return helper, nil }, func() string { return toolsDir }, "")
	if p3.Facts["tools"] != wantTools {
		t.Fatalf("RecordToolsFact tools = %q, want %q", p3.Facts["tools"], wantTools)
	}
}
