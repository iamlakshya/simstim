package client

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func makeUpgradeTarGz(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range entries {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o755,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeTestReleaseSigner(t *testing.T, dir, name string) (keyPath, signerLine string) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	keyPath = filepath.Join(dir, name)
	if out, err := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, out)
	}
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(pub))
	return keyPath, fmt.Sprintf(`release namespaces="file" %s %s`, fields[0], fields[1])
}

func signTestChecksums(t *testing.T, keyPath string, sums []byte) []byte {
	t.Helper()
	f := filepath.Join(t.TempDir(), "checksums.txt")
	if err := os.WriteFile(f, sums, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-Y", "sign", "-n", "file", "-f", keyPath, f).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen sign: %v: %s", err, out)
	}
	sig, err := os.ReadFile(f + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestDownloadAndVerifyReleaseAndAtomicInstall(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("upgrade binary test targets Unix")
	}
	dir := t.TempDir()
	keyPath, signerLine := makeTestReleaseSigner(t, dir, "rel")
	otherKey, _ := makeTestReleaseSigner(t, dir, "other")

	const ver = "0.2.0"
	const tag = "v0.2.0"
	archiveName := fmt.Sprintf("%s_%s_%s_%s.tar.gz", brand.Name, ver, runtime.GOOS, runtime.GOARCH)
	newBinContent := []byte("#!/bin/sh\nif [ \"$1\" = \"version\" ]; then printf '{\"v\":1,\"version\":\"0.2.0\",\"protocol\":\"1.0\",\"helper\":\"0.2.0-deadbeef\"}\\n'; exit 0; fi\n")
	archiveBytes := makeUpgradeTarGz(t, map[string][]byte{
		brand.Name:  newBinContent,
		"README.md": []byte("# readme\n"),
	})
	sumHex := sha256.Sum256(archiveBytes)
	sumsBytes := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sumHex[:]), archiveName))
	sigBytes := signTestChecksums(t, keyPath, sumsBytes)

	// CDN server on a different host/port to verify Authorization header is stripped on redirect.
	var cdnGotAuth atomic.Bool
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			cdnGotAuth.Store(true)
		}
		_, _ = w.Write(archiveBytes)
	}))
	defer cdn.Close()

	var originGotAuth atomic.Bool
	files := map[string][]byte{
		"checksums.txt":     sumsBytes,
		"checksums.txt.sig": sigBytes,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer secret-tok" {
			originGotAuth.Store(true)
		}
		if r.URL.Path == "/repos/acme/app/releases/latest" {
			_ = json.NewEncoder(w).Encode(map[string]string{"tag_name": tag})
			return
		}
		if r.URL.Path == "/dl/"+tag+"/"+archiveName {
			http.Redirect(w, r, cdn.URL+"/"+archiveName, http.StatusFound)
			return
		}
		if name, ok := strings.CutPrefix(r.URL.Path, "/dl/"+tag+"/"); ok {
			if b, found := files[name]; found {
				_, _ = w.Write(b)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	execPath := filepath.Join(dir, brand.Name)
	if err := os.WriteFile(execPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	opts := UpgradeOptions{
		CurrentVersion: "0.1.3",
		APIBaseURL:     srv.URL,
		DownloadBase:   srv.URL + "/dl",
		Repo:           "acme/app",
		GitHubToken:    "secret-tok",
		Signers:        signerLine,
		ExecPath:       execPath,
	}

	plan, err := ResolveUpgradePlan(context.Background(), opts)
	if err != nil {
		t.Fatalf("ResolveUpgradePlan: %v", err)
	}
	if plan.Action != UpgradeActionAvailable || plan.TargetTag != tag || plan.TargetVersion != ver {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	bin, err := DownloadAndVerifyRelease(context.Background(), opts, plan)
	if err != nil {
		t.Fatalf("DownloadAndVerifyRelease: %v", err)
	}
	if !bytes.Equal(bin, newBinContent) {
		t.Fatalf("extracted binary mismatch")
	}
	if !originGotAuth.Load() {
		t.Error("expected Authorization header on origin request")
	}
	if cdnGotAuth.Load() {
		t.Error("Authorization header leaked across cross-host redirect")
	}

	if err := InstallBinaryAtomic(execPath, bin); err != nil {
		t.Fatalf("InstallBinaryAtomic: %v", err)
	}
	gotOnDisk, err := os.ReadFile(execPath)
	if err != nil || !bytes.Equal(gotOnDisk, newBinContent) {
		t.Fatalf("binary on disk not replaced cleanly: err=%v len=%d", err, len(gotOnDisk))
	}
	info, err := ProbeBinaryVersion(context.Background(), execPath)
	if err != nil || info.Version != "0.2.0" || info.Helper != "0.2.0-deadbeef" {
		t.Fatalf("ProbeBinaryVersion = %+v, %v", info, err)
	}

	// Already up to date when running same or newer version without --to.
	for _, cur := range []string{"0.2.0", "0.3.0"} {
		upOpts := opts
		upOpts.CurrentVersion = cur
		upPlan, err := ResolveUpgradePlan(context.Background(), upOpts)
		if err != nil || upPlan.Action != UpgradeActionUpToDate {
			t.Fatalf("cur=%s: plan=%+v err=%v, want up_to_date", cur, upPlan, err)
		}
	}

	// Explicit --to allows targeting an older release.
	downOpts := opts
	downOpts.CurrentVersion = "0.3.0"
	downOpts.TargetVersion = "0.2.0"
	downPlan, err := ResolveUpgradePlan(context.Background(), downOpts)
	if err != nil || downPlan.Action != UpgradeActionAvailable || downPlan.TargetTag != "v0.2.0" {
		t.Fatalf("explicit --to: plan=%+v err=%v", downPlan, err)
	}

	// Fail closed: tampered checksums break signature.
	files["checksums.txt"] = append(slicesClone(sumsBytes), []byte("0000000000000000000000000000000000000000000000000000000000000000  evil.tar.gz\n")...)
	if _, err := DownloadAndVerifyRelease(context.Background(), opts, plan); !isUserErrCode(err, "signature_invalid", KindRefused) {
		t.Errorf("tampered checksums err = %v, want signature_invalid", err)
	}
	files["checksums.txt"] = sumsBytes

	// Fail closed: untrusted key signature.
	files["checksums.txt.sig"] = signTestChecksums(t, otherKey, sumsBytes)
	if _, err := DownloadAndVerifyRelease(context.Background(), opts, plan); !isUserErrCode(err, "signature_invalid", KindRefused) {
		t.Errorf("untrusted key err = %v, want signature_invalid", err)
	}
	files["checksums.txt.sig"] = sigBytes

	// Fail closed: checksum mismatch on archive.
	origArchive := archiveBytes
	archiveBytes = append(slicesClone(origArchive), 'x')
	if _, err := DownloadAndVerifyRelease(context.Background(), opts, plan); !isUserErrCode(err, "checksum_mismatch", KindRefused) {
		t.Errorf("tampered archive err = %v, want checksum_mismatch", err)
	}

	// Fail closed: archive containing only nested/traversal entry is refused.
	badArchive := makeUpgradeTarGz(t, map[string][]byte{
		"sub/" + brand.Name: []byte("bad"),
		"../" + brand.Name:  []byte("worse"),
	})
	badSum := sha256.Sum256(badArchive)
	badSums := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(badSum[:]), archiveName))
	archiveBytes = badArchive
	files["checksums.txt"] = badSums
	files["checksums.txt.sig"] = signTestChecksums(t, keyPath, badSums)
	if _, err := DownloadAndVerifyRelease(context.Background(), opts, plan); !isUserErrCode(err, "archive_invalid", KindFailed) {
		t.Errorf("traversal archive err = %v, want archive_invalid", err)
	}

	// Mirror URL requires explicit --to.
	mirrorOpts := opts
	mirrorOpts.ReleasesURL = srv.URL + "/dl/" + tag
	if _, err := ResolveUpgradePlan(context.Background(), mirrorOpts); !isUserErrCode(err, "version_required", KindUsage) {
		t.Errorf("mirror without --to err = %v, want version_required", err)
	}

	// Mirror URL must NEVER receive GITHUB_TOKEN in Authorization header.
	var mirrorGotAuth atomic.Bool
	mirrorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			mirrorGotAuth.Store(true)
		}
		switch strings.TrimPrefix(r.URL.Path, "/") {
		case "checksums.txt":
			_, _ = w.Write(sumsBytes)
		case "checksums.txt.sig":
			_, _ = w.Write(sigBytes)
		case archiveName:
			_, _ = w.Write(origArchive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirrorSrv.Close()
	mirrorDownloadOpts := UpgradeOptions{
		CurrentVersion: "0.1.3",
		TargetVersion:  tag,
		ReleasesURL:    mirrorSrv.URL,
		GitHubToken:    "secret-tok",
		Signers:        signerLine,
		ExecPath:       execPath,
	}
	mirrorPlan, err := ResolveUpgradePlan(context.Background(), mirrorDownloadOpts)
	if err != nil {
		t.Fatalf("mirror ResolveUpgradePlan: %v", err)
	}
	if _, err := DownloadAndVerifyRelease(context.Background(), mirrorDownloadOpts, mirrorPlan); err != nil {
		t.Fatalf("mirror DownloadAndVerifyRelease: %v", err)
	}
	if mirrorGotAuth.Load() {
		t.Errorf("GITHUB_TOKEN was leaked to %s mirror", brand.Env("RELEASES_URL"))
	}

	// Direct unit check of token host/scheme policy.
	for _, tc := range []struct {
		raw           string
		allowLoopback bool
		want          bool
	}{
		{"https://api.github.com/repos/acme/app/releases/latest", false, true},
		{"https://github.com/acme/app/releases/download/v0.2.0/checksums.txt", false, true},
		{"http://github.com/acme/app/releases/download/v0.2.0/checksums.txt", false, false},
		{"https://mirror.example.com/v0.2.0/checksums.txt", false, false},
		{"https://mirror.example.com/v0.2.0/checksums.txt", true, false},
		{"http://127.0.0.1:8080/checksums.txt", false, false},
		{"http://127.0.0.1:8080/checksums.txt", true, true},
	} {
		if got := shouldAttachGitHubToken(tc.raw, tc.allowLoopback); got != tc.want {
			t.Errorf("shouldAttachGitHubToken(%q, %v) = %v, want %v", tc.raw, tc.allowLoopback, got, tc.want)
		}
	}

	// Unsupported platform fails cleanly.
	winOpts := opts
	winOpts.GOOS = "windows"
	if _, err := ResolveUpgradePlan(context.Background(), winOpts); !isUserErrCode(err, "unsupported_platform", KindFailed) {
		t.Errorf("windows platform err = %v, want unsupported_platform", err)
	}
}

func slicesClone(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func isUserErrCode(err error, code string, kind Kind) bool {
	var ue *UserError
	return errors.As(err, &ue) && ue.Code == code && ue.Kind == kind
}
