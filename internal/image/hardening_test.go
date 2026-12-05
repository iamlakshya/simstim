package image

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/filelock"
	"github.com/iamlakshya/simstim/internal/redact"
)

func TestSecretScannerShortAndFourByteBase64(t *testing.T) {
	// 1. Values shorter than redact.MinSecretLen fail closed rather than silently passing.
	shortSC := NewSecretScanner(map[string]string{"SHORT": "abc"})
	defer shortSC.Clear()
	if err := shortSC.Validate(); err == nil {
		t.Fatal("Validate() succeeded for 3-byte secret, want image_secret error")
	} else if ie, ok := AsError(err); !ok || ie.Code != CodeSecret || strings.Contains(err.Error(), "abc") {
		t.Fatalf("Validate() err = %v, want CodeSecret without value", err)
	}
	var dst bytes.Buffer
	if _, err := shortSC.CopyAndScan("/etc/a.txt", &dst, strings.NewReader("clean"), 5); err == nil {
		t.Fatal("CopyAndScan passed with unscannable short secret")
	}

	// 2. 4-byte secrets are caught across all 3 embedded base64 alignments (e.g. base64("!abcd!") == "IWFiY2Qh").
	fourSC := NewSecretScanner(map[string]string{"FOUR": "abcd"})
	defer fourSC.Clear()
	if err := fourSC.Validate(); err != nil {
		t.Fatalf("Validate(4-byte) = %v, want nil", err)
	}
	for _, prefix := range []string{"", "!", "!!"} {
		payload := []byte(base64.StdEncoding.EncodeToString([]byte(prefix + "abcd!")))
		dst.Reset()
		_, err := fourSC.CopyAndScan("/etc/b.txt", &dst, bytes.NewReader(payload), int64(len(payload)))
		if ie, ok := AsError(err); !ok || ie.Code != CodeSecret {
			t.Fatalf("4-byte base64 (prefix=%q, payload=%q) err = %v, want CodeSecret", prefix, payload, err)
		}
	}
}

func TestSaveTarFilterAccountsExcludedEntriesAndDevicesAgainstLimits(t *testing.T) {
	t.Run("excluded entries hit MaxEntries", func(t *testing.T) {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for i := range 20 {
			name := fmt.Sprintf("home/agent/.ssh/key_%d", i)
			_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: 1, Typeflag: tar.TypeReg})
			_, _ = tw.Write([]byte("x"))
		}
		_ = tw.Close()

		_, _, _, err := filterAndScanSaveTar(&buf, io.Discard, SaveStageConfig{Ref: "test"}, Limits{
			MaxEntries:           5,
			MaxUncompressedBytes: 1 << 20,
			MaxPathBytes:         256,
		})
		if ie, ok := AsError(err); !ok || ie.Code != CodeTooLarge {
			t.Fatalf("excluded entries err = %v, want CodeTooLarge", err)
		}
	})

	t.Run("excluded file body hits MaxUncompressedBytes", func(t *testing.T) {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		body := bytes.Repeat([]byte("a"), 2048)
		_ = tw.WriteHeader(&tar.Header{Name: "tmp/big.bin", Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
		_ = tw.Close()

		_, _, _, err := filterAndScanSaveTar(&buf, io.Discard, SaveStageConfig{Ref: "test"}, Limits{
			MaxEntries:           10,
			MaxUncompressedBytes: 1024,
			MaxPathBytes:         256,
		})
		if ie, ok := AsError(err); !ok || ie.Code != CodeTooLarge {
			t.Fatalf("excluded body err = %v, want CodeTooLarge", err)
		}
	})

	t.Run("device nodes hit MaxEntries", func(t *testing.T) {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for i := range 10 {
			_ = tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("dev/null_%d", i), Mode: 0o600, Typeflag: tar.TypeChar})
		}
		_ = tw.Close()

		_, _, _, err := filterAndScanSaveTar(&buf, io.Discard, SaveStageConfig{Ref: "test"}, Limits{
			MaxEntries:           5,
			MaxUncompressedBytes: 1 << 20,
			MaxPathBytes:         256,
		})
		if ie, ok := AsError(err); !ok || ie.Code != CodeTooLarge {
			t.Fatalf("device nodes err = %v, want CodeTooLarge", err)
		}
	})
}

func TestPickPipeConvertErrorPrefersConsumerErrorOverClosedPipe(t *testing.T) {
	closedPipe := fmt.Errorf("write tar header: %w", io.ErrClosedPipe)
	convErr := errors.New("ext4 conversion boom")
	got := pickPipeConvertError("myref", pipeConvertResult{prodErr: closedPipe, convErr: convErr})
	if ie, ok := AsError(got); !ok || ie.Code != CodeBadLayer || !strings.Contains(got.Error(), "ext4 conversion boom") {
		t.Fatalf("pickPipeConvertError = %v, want CodeBadLayer wrapping convErr", got)
	}
	fsErr := &Error{Code: CodeTooLarge, Message: "rootfs too large"}
	gotFS := pickPipeConvertError("myref", pipeConvertResult{prodErr: closedPipe, fsErr: fsErr})
	if !errors.Is(gotFS, fsErr) {
		t.Fatalf("pickPipeConvertError(fsErr) = %v, want %v", gotFS, fsErr)
	}
}

func TestKeepSavedLocksAgainstPruneAndRollsBackOnWriteFailure(t *testing.T) {
	store := NewStore(t.TempDir())
	t.Cleanup(func() { _ = RemoveTree(store.Dir) })
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	const body = "hello\n"
	_ = tw.WriteHeader(&tar.Header{Name: "etc/hello.txt", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	rawTar := tarBuf.Bytes()
	saveID := NewSaveID()
	stageDir, err := store.IncomingDir(saveID)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := StageSaveFromTar(bytes.NewReader(rawTar), stageDir, saveID, SaveStageConfig{
		Ref: "rollback-test",
	})
	if err != nil {
		t.Fatalf("StageSaveFromTar: %v", err)
	}

	// 1. Holding the per-saveID incoming lock prevents pruneIncoming from deleting stageDir.
	oldTime := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(stageDir, oldTime, oldTime)
	unlock, err := lockFile(store.incomingLockPath(saveID), true)
	if err != nil {
		t.Fatal(err)
	}
	store.pruneIncoming(time.Now())
	if _, statErr := os.Stat(stageDir); statErr != nil {
		unlock()
		t.Fatalf("pruneIncoming deleted locked stageDir: %v", statErr)
	}
	unlock()

	// 2. If writeRecord fails (simulate by placing a directory at record.json),
	// KeepSaved must roll back rootfs.img, rootfs/, and rootfs.json and leave stageDir intact.
	if runtime.GOOS != "windows" {
		hexDigest, err := ParseSHA256(meta.Digest)
		if err != nil {
			t.Fatal(err)
		}
		imgDir := filepath.Join(store.Dir, hexDigest)
		if err := os.MkdirAll(store.recordPath(hexDigest), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.KeepSaved(saveID); err == nil {
			t.Fatal("KeepSaved succeeded despite colliding record.json directory")
		}
		// Destination image and rootfs must be rolled back.
		if pathExists(store.ImagePath(hexDigest)) {
			t.Error("KeepSaved left rootfs.img behind after writeRecord failure")
		}
		if pathExists(store.RootfsPath(hexDigest)) {
			t.Error("KeepSaved left rootfs/ behind after writeRecord failure")
		}
		if pathExists(store.rootfsRecordPath(hexDigest)) {
			t.Error("KeepSaved left rootfs.json behind after writeRecord failure")
		}
		// Staged image and rootfs must still exist so retry can succeed.
		if !pathExists(filepath.Join(stageDir, "rootfs.img")) || !pathExists(filepath.Join(stageDir, "rootfs")) {
			t.Error("KeepSaved consumed staged files despite writeRecord failure")
		}
		// Remove the obstructing directory and verify a clean retry succeeds!
		if err := os.RemoveAll(imgDir); err != nil {
			t.Fatal(err)
		}
		rec, _, err := store.KeepSaved(saveID)
		if err != nil {
			t.Fatalf("retry KeepSaved after rollback failed: %v", err)
		}
		if rec.Digest != meta.Digest {
			t.Fatalf("retry KeepSaved digest = %s, want %s", rec.Digest, meta.Digest)
		}
	}
}

func pathExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func TestFetchSignaturesPropagatesReferrers500(t *testing.T) {
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/" || r.URL.Path == "/v2":
			w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
			w.WriteHeader(http.StatusOK)
		case strings.Contains(r.URL.Path, "/referrers/"):
			http.Error(w, "upstream registry error", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	refStr := strings.TrimPrefix(srv.URL, "http://") + "/acme/dev"
	_, err := FetchSignatures(context.Background(), refStr, digest, PullOptions{Insecure: true})
	if err == nil {
		t.Fatal("FetchSignatures returned nil on HTTP 500 from /referrers/, want registry error")
	}
	if strings.Contains(err.Error(), "has no signature") {
		t.Fatalf("FetchSignatures misclassified /referrers/ 500 as missing signature: %v", err)
	}
}

func TestImageLockContextDeadlineAndCancel(t *testing.T) {
	lp := filepath.Join(t.TempDir(), "img.lock")
	unlock, err := lockFile(lp, true)
	if err != nil {
		t.Fatal(err)
	}
	unlocked := false
	defer func() {
		if !unlocked {
			unlock()
		}
	}()

	// Bounded wait fails with filelock.ErrBusy rather than hanging forever.
	if _, err := lockFileWithWait(context.Background(), lp, 30*time.Millisecond, true); !errors.Is(err, filelock.ErrBusy) {
		t.Fatalf("contended lockFileWithWait = %v, want ErrBusy", err)
	}
	// Context cancellation returns context.Canceled immediately.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := lockFileContext(ctx, lp, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled lockFileContext = %v, want context.Canceled", err)
	}
	unlock()
	unlocked = true

	// Shared locks can coexist via lockFile and lockFileContext.
	u1, err := lockFile(lp, false)
	if err != nil {
		t.Fatalf("first shared lock: %v", err)
	}
	defer u1()
	u2, err := lockFileContext(context.Background(), lp, false)
	if err != nil {
		t.Fatalf("second shared lock: %v", err)
	}
	u2()
}

func TestStoreGetHintsIncludeBrandAndSharedPrivateNamePolicy(t *testing.T) {
	store := NewStore(t.TempDir())
	_, _, err := store.Get("")
	if ie, ok := AsError(err); !ok || !strings.Contains(ie.Hint, brand.Name+" image ls") {
		t.Errorf("Get('') err = %v (hint=%q), want hint containing %q", err, ie, brand.Name+" image ls")
	}
	_, _, err = store.Get("deadbeef")
	if ie, ok := AsError(err); !ok || !strings.Contains(ie.Hint, brand.Name+" image ls") {
		t.Errorf("Get('deadbeef') err = %v (hint=%q), want hint containing %q", err, ie, brand.Name+" image ls")
	}
	if !redact.IsPrivateName(".env.local") || redact.IsPrivateName(".env.example") {
		t.Error("redact.IsPrivateName failed .env / template distinction")
	}
}
