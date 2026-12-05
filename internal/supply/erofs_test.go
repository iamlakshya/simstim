package supply

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseAndCheckMkfsErofsVersion(t *testing.T) {
	t.Parallel()

	good := []struct {
		raw  string
		want string
	}{
		{"mkfs.erofs (erofs-utils) 1.9.3\n", "1.9.3"},
		{"mkfs.erofs (erofs-utils) 1.9.4\n", "1.9.4"},
		{"mkfs.erofs 1.10.0\n", "1.10.0"},
		{"mkfs.erofs (erofs-utils) v1.9.3-g7db78788\n", "1.9.3"},
		{"mkfs.erofs 2.0\n", "2.0"},
		{"mkfs.erofs (erofs-utils) 2026 1.9.4\n", "1.9.4"},
	}
	for _, tc := range good {
		got, err := ParseMkfsErofsVersion(tc.raw)
		if err != nil {
			t.Fatalf("ParseMkfsErofsVersion(%q): %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ParseMkfsErofsVersion(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if err := CheckMkfsErofsVersion(got); err != nil {
			t.Fatalf("CheckMkfsErofsVersion(%q): %v", got, err)
		}
	}

	old := []struct {
		raw  string
		want string
	}{
		{"mkfs.erofs (erofs-utils) 1.8.6\n", "1.8.6"},
		{"mkfs.erofs (erofs-utils) 1.9.2\n", "1.9.2"},
		{"mkfs.erofs 1.7.1\n", "1.7.1"},
	}
	for _, tc := range old {
		got, err := ParseMkfsErofsVersion(tc.raw)
		if err != nil {
			t.Fatalf("ParseMkfsErofsVersion(%q): %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ParseMkfsErofsVersion(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		err = CheckMkfsErofsVersion(got)
		if err == nil {
			t.Fatalf("CheckMkfsErofsVersion(%q) = nil, want error", got)
		}
		wantMsg := "repro: mkfs.erofs is " + tc.want + ", and a reproducible tools image needs 1.9.3 or later."
		if !strings.Contains(err.Error(), wantMsg) || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("CheckMkfsErofsVersion(%q) = %q, want %q with Try:", got, err.Error(), wantMsg)
		}
	}

	if _, err := ParseMkfsErofsVersion("mkfs.erofs unknown"); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("unparseable version err = %v, want error with Try:", err)
	}
}

func TestCheckMkfsErofsBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell test stub requires Unix")
	}
	// Do not call t.Parallel(): writing 0o700 scripts while another parallel
	// test forks can inherit the write descriptor and trigger ETXTBSY (go#22315).

	dir := t.TempDir()
	writeStub := func(name, versionOut string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		body := "#!/bin/sh\necho '" + versionOut + "'\n"
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	oldBin := writeStub("mkfs-old", "mkfs.erofs (erofs-utils) 1.8.6")
	if _, err := CheckMkfsErofsBinary(ctx, oldBin); err == nil || !strings.Contains(err.Error(), "repro: mkfs.erofs is 1.8.6, and a reproducible tools image needs 1.9.3 or later.") {
		t.Fatalf("CheckMkfsErofsBinary(1.8.6) = %v, want spec 20.6 error", err)
	}

	newBin := writeStub("mkfs-new", "mkfs.erofs (erofs-utils) 1.9.4")
	got, err := CheckMkfsErofsBinary(ctx, newBin)
	if err != nil || got != "1.9.4" {
		t.Fatalf("CheckMkfsErofsBinary(1.9.4) = (%q, %v), want (1.9.4, nil)", got, err)
	}

	failBin := filepath.Join(dir, "mkfs-fail")
	if err := os.WriteFile(failBin, []byte("#!/bin/sh\necho 'mkfs.erofs (erofs-utils) 1.9.4'\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if ver, err := CheckMkfsErofsBinary(ctx, failBin); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("CheckMkfsErofsBinary(exit 1 with version output) = (%q, %v), want error with Try:", ver, err)
	}

	hangBin := filepath.Join(dir, "mkfs-hang")
	if err := os.WriteFile(hangBin, []byte("#!/bin/sh\necho 'mkfs.erofs (erofs-utils) 1.9.4'\nexec sleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer shortCancel()
	if ver, err := CheckMkfsErofsBinary(shortCtx, hangBin); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CheckMkfsErofsBinary(cancelled with version output) = (%q, %v), want context.DeadlineExceeded", ver, err)
	}

	// Descendant retaining stdout must be killed with the process group so cancellation
	// returns promptly rather than waiting for the descendant to exit.
	descBin := filepath.Join(dir, "mkfs-descendant")
	if err := os.WriteFile(descBin, []byte("#!/bin/sh\necho 'mkfs.erofs (erofs-utils) 1.9.4'\n(sleep 5) &\nsleep 5\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	descCtx, descCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer descCancel()
	start := time.Now()
	if ver, err := CheckMkfsErofsBinary(descCtx, descBin); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CheckMkfsErofsBinary(descendant pipe) = (%q, %v), want context.DeadlineExceeded", ver, err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("CheckMkfsErofsBinary(descendant pipe) took %v (> 2s), descendant leaked", elapsed)
	}

	// A caller context with no deadline must still hit the fallback timeout.
	if ver, err := checkMkfsErofsBinary(context.Background(), hangBin, 150*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("checkMkfsErofsBinary(no deadline) = (%q, %v), want context.DeadlineExceeded", ver, err)
	}

	// Oversized stdout must be bounded without failing a normal leading version line.
	noisyBin := filepath.Join(dir, "mkfs-noisy")
	if err := os.WriteFile(noisyBin, []byte("#!/bin/sh\necho 'mkfs.erofs (erofs-utils) 1.9.4'\nhead -c 262144 /dev/zero | tr '\\0' 'x'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if ver, err := CheckMkfsErofsBinary(ctx, noisyBin); err != nil || ver != "1.9.4" {
		t.Fatalf("CheckMkfsErofsBinary(noisy) = (%q, %v), want (1.9.4, nil)", ver, err)
	}
}

func TestCheckLockBuilderAndErofsUtils(t *testing.T) {
	t.Parallel()

	base, err := LoadLock(filepath.Join("..", "..", "guest", "supply.lock"))
	if err != nil {
		t.Fatalf("LoadLock: %v", err)
	}
	if !strings.Contains(base.Builder.Image, "@sha256:") {
		t.Fatalf("repo guest/supply.lock [builder].image = %q, want @sha256 pin", base.Builder.Image)
	}
	if base.ErofsUtils.Version != "1.9.4" {
		t.Fatalf("repo guest/supply.lock [erofs_utils].version = %q, want 1.9.4", base.ErofsUtils.Version)
	}

	t.Run("unpinned builder image tag rejected", func(t *testing.T) {
		bad := base
		bad.Builder.Image = "docker.io/library/debian:trixie-slim"
		if err := CheckLock(bad); err == nil || !strings.Contains(err.Error(), "@sha256") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("err = %v, want @sha256 error with Try:", err)
		}
	})

	t.Run("old erofs_utils version rejected", func(t *testing.T) {
		bad := base
		bad.ErofsUtils.Version = "1.8.6"
		if err := CheckLock(bad); err == nil || !strings.Contains(err.Error(), "1.9.3 or later") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("err = %v, want >= 1.9.3 error with Try:", err)
		}
	})

	t.Run("erofs_utils version disagrees with pin ref", func(t *testing.T) {
		bad := base
		bad.ErofsUtils.Version = "1.9.5"
		if err := CheckLock(bad); err == nil || !strings.Contains(err.Error(), "disagrees") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("err = %v, want disagreement error with Try:", err)
		}
	})
}
