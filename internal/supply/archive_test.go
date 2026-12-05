package supply

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestTarGz(t *testing.T, entries []struct {
	name string
	data []byte
}) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o644,
			Size:     int64(len(e.data)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestExtractVerifiedTarMemberValidatesInputsAndDoesNotPanic(t *testing.T) {
	t.Parallel()
	payload := []byte("hello-verified-member")
	arc := writeTestTarGz(t, []struct {
		name string
		data []byte
	}{
		{name: "./bin/tool", data: payload},
		{name: "./bin/empty", data: nil},
	})

	// Short/invalid wantSHA with matching size must return an error, never panic on wantSHA[:12].
	for _, badSHA := range []string{"", "abc", strings.Repeat("a", 63), strings.Repeat("z", 64)} {
		dst := filepath.Join(t.TempDir(), "out-bad-sha")
		err := ExtractVerifiedTarMember(context.Background(), arc, "tar.gz", "bin/tool", dst, int64(len(payload)), badSHA)
		if err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("ExtractVerifiedTarMember(wantSHA=%q) = %v, want error with Try:", badSHA, err)
		}
		if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
			t.Fatalf("dst %s should not exist after bad wantSHA=%q", dst, badSHA)
		}
	}

	// Negative wantSize must fail before creating dstPath.
	dstNeg := filepath.Join(t.TempDir(), "out-neg")
	if err := ExtractVerifiedTarMember(context.Background(), arc, "tar.gz", "bin/tool", dstNeg, -1, sha256HexBytes(payload)); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("ExtractVerifiedTarMember(wantSize=-1) = %v, want error with Try:", err)
	}
	if _, statErr := os.Stat(dstNeg); !os.IsNotExist(statErr) {
		t.Fatalf("dst %s should not exist after negative wantSize", dstNeg)
	}

	// Zero-byte regular file with matching empty SHA-256 succeeds.
	dstEmpty := filepath.Join(t.TempDir(), "out-empty")
	if err := ExtractVerifiedTarMember(context.Background(), arc, "tar.gz", "bin/empty", dstEmpty, 0, sha256HexBytes(nil)); err != nil {
		t.Fatalf("ExtractVerifiedTarMember(empty member) = %v, want nil", err)
	}
	gotEmpty, err := os.ReadFile(dstEmpty)
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("empty member bytes = %q (err=%v), want empty", gotEmpty, err)
	}
}

func TestExtractVerifiedTarMemberHonoursCancellationDuringCopy(t *testing.T) {
	t.Parallel()
	// 64 MiB compressible payload so gzip is tiny on disk but copy takes >5ms.
	big := bytes.Repeat([]byte("A"), 64<<20)
	arc := writeTestTarGz(t, []struct {
		name string
		data []byte
	}{
		{name: "big.bin", data: big},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Millisecond)
	defer cancel()
	dst := filepath.Join(t.TempDir(), "big.out")
	err := ExtractVerifiedTarMember(ctx, arc, "tar.gz", "big.bin", dst, int64(len(big)), sha256HexBytes(big))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ExtractVerifiedTarMember under 2ms timeout = %v, want context.DeadlineExceeded", err)
	}
	if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
		t.Fatalf("cancelled extract left partial file %s behind", dst)
	}
}

func TestExtractVerifiedTarMemberCancellationDuringSkipAndCaps(t *testing.T) {
	t.Parallel()
	// 1. Cancellation while tr.Next() is skipping a large preceding member.
	bigSkip := bytes.Repeat([]byte("S"), 64<<20)
	target := []byte("small-target")
	arcSkip := writeTestTarGz(t, []struct {
		name string
		data []byte
	}{
		{name: "big-ignored.bin", data: bigSkip},
		{name: "target.bin", data: target},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Millisecond)
	defer cancel()
	dst := filepath.Join(t.TempDir(), "target.out")
	err := ExtractVerifiedTarMember(ctx, arcSkip, "tar.gz", "target.bin", dst, int64(len(target)), sha256HexBytes(target))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("skip under 2ms timeout = %v, want context.DeadlineExceeded", err)
	}

	// 2. Expanded-byte cap stops reading oversized skipped members.
	smallArc := writeTestTarGz(t, []struct {
		name string
		data []byte
	}{
		{name: "ignored.bin", data: bytes.Repeat([]byte("X"), 4096)},
		{name: "target.bin", data: target},
	})
	err = extractVerifiedTarMemberBounded(context.Background(), smallArc, "tar.gz", "target.bin", filepath.Join(t.TempDir(), "out"), int64(len(target)), sha256HexBytes(target), 100, 1024)
	if err == nil || !strings.Contains(err.Error(), "expanded data exceeds") || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("expanded-bytes cap err = %v, want limit error with Try:", err)
	}

	// 3. Entry-count cap rejects archives with too many entries.
	err = extractVerifiedTarMemberBounded(context.Background(), smallArc, "tar.gz", "target.bin", filepath.Join(t.TempDir(), "out"), int64(len(target)), sha256HexBytes(target), 1, 1<<20)
	if err == nil || !strings.Contains(err.Error(), "exceeds 1 entries") || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("entry-count cap err = %v, want entry-limit error with Try:", err)
	}

	// 4. Duplicate requested members and duplicate destination paths fail before extraction.
	tmp := t.TempDir()
	dstA := filepath.Join(tmp, "a")
	dstB := filepath.Join(tmp, "b")
	err = ExtractVerifiedTarMembers(context.Background(), smallArc, "tar.gz", []TarMemberSpec{
		{Name: "target.bin", DstPath: dstA, ExactSize: int64(len(target)), WantSHA: strings.Repeat("0", 64)},
		{Name: "./target.bin", DstPath: dstB, ExactSize: int64(len(target)), WantSHA: sha256HexBytes(target)},
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate archive member") {
		t.Fatalf("duplicate requested member err = %v, want duplicate archive member error", err)
	}
	if _, statErr := os.Stat(dstB); !os.IsNotExist(statErr) {
		t.Fatalf("dstB %s should not exist after duplicate member rejection", dstB)
	}
	err = ExtractVerifiedTarMembers(context.Background(), smallArc, "tar.gz", []TarMemberSpec{
		{Name: "ignored.bin", DstPath: dstA, ExactSize: 4096, WantSHA: sha256HexBytes(bytes.Repeat([]byte("X"), 4096))},
		{Name: "target.bin", DstPath: filepath.Join(tmp, ".", "a"), ExactSize: int64(len(target)), WantSHA: sha256HexBytes(target)},
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate destination path") {
		t.Fatalf("duplicate destination path err = %v, want duplicate destination path error", err)
	}

	// 5. Duplicate tar entries inside the archive are rejected regardless of order or single-member extraction.
	dupArc := writeTestTarGz(t, []struct {
		name string
		data []byte
	}{
		{name: "a.bin", data: target},
		{name: "b.bin", data: []byte("other")},
		{name: "./a.bin", data: target},
	})
	dupOutSingle := filepath.Join(tmp, "dup-single")
	if err := ExtractVerifiedTarMember(context.Background(), dupArc, "tar.gz", "a.bin", dupOutSingle, int64(len(target)), sha256HexBytes(target)); err == nil || !strings.Contains(err.Error(), "duplicate member") {
		t.Fatalf("single-member duplicate tar entry err = %v, want duplicate member error", err)
	}
	if _, statErr := os.Stat(dupOutSingle); !os.IsNotExist(statErr) {
		t.Fatalf("duplicate tar entry left %s behind", dupOutSingle)
	}
	dupOutA := filepath.Join(tmp, "dup-a")
	dupOutB := filepath.Join(tmp, "dup-b")
	err = ExtractVerifiedTarMembers(context.Background(), dupArc, "tar.gz", []TarMemberSpec{
		{Name: "a.bin", DstPath: dupOutA, ExactSize: int64(len(target)), WantSHA: sha256HexBytes(target)},
		{Name: "b.bin", DstPath: dupOutB, ExactSize: 5, WantSHA: sha256HexBytes([]byte("other"))},
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate member") {
		t.Fatalf("multi-member [A, B, A] duplicate tar entry err = %v, want duplicate member error", err)
	}
	for _, p := range []string{dupOutA, dupOutB} {
		if _, statErr := os.Stat(p); !os.IsNotExist(statErr) {
			t.Fatalf("multi-member duplicate rollback left %s behind", p)
		}
	}
}
