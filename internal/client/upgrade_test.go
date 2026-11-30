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
	"io"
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

func TestNormalizeReleaseTagAndCompareSemver(t *testing.T) {
	for _, tc := range []struct {
		in      string
		wantTag string
		wantVer string
	}{
		{"v0.2.0", "v0.2.0", "0.2.0"},
		{"0.2.0", "v0.2.0", "0.2.0"},
		{"v1.10.3-rc.1", "v1.10.3-rc.1", "1.10.3-rc.1"},
		{"1.0.0+build.5", "v1.0.0+build.5", "1.0.0+build.5"},
	} {
		tag, ver, err := NormalizeReleaseTag(tc.in)
		if err != nil || tag != tc.wantTag || ver != tc.wantVer {
			t.Errorf("NormalizeReleaseTag(%q) = (%q, %q, %v), want (%q, %q, nil)", tc.in, tag, ver, err, tc.wantTag, tc.wantVer)
		}
	}
	for _, bad := range []string{
		"", "dev", "v0.2", "v01.2.3", "../v0.2.0", "v0.2.0/foo", "-v0.2.0", "v0.2.0?x=1", "v0.2.0-",
		"v0.2.0+", "v0.2.0+%2e%2e%2fevil", "v0.2.0+\x1b[31m", "v0.2.0+a..b", "v0.2.0+foo/bar",
	} {
		if _, _, err := NormalizeReleaseTag(bad); err == nil {
			t.Errorf("NormalizeReleaseTag(%q) unexpectedly succeeded", bad)
		}
	}

	for _, tc := range []struct {
		a, b   string
		want   int
		wantOK bool
	}{
		{"0.1.3", "0.2.0", -1, true},
		{"v0.2.0", "0.2.0", 0, true},
		{"0.2.1", "0.2.0", 1, true},
		{"0.2.0-rc.1", "0.2.0", -1, true},
		{"0.2.0-rc.2", "0.2.0-rc.1", 1, true},
		{"0.2.0-rc.10", "0.2.0-rc.2", 1, true},
		{"1.0.0--1", "1.0.0-1", 1, true},
		{"dev", "0.2.0", 0, false},
		{"0.2.0", "dev", 0, false},
	} {
		got, ok := CompareSemver(tc.a, tc.b)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("CompareSemver(%q, %q) = (%d, %v), want (%d, %v)", tc.a, tc.b, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestDetectInstallManager(t *testing.T) {
	for _, tc := range []struct {
		raw, resolved, want string
	}{
		{"/opt/homebrew/bin/app", "/opt/homebrew/Caskroom/app/0.1.3/app", "homebrew"},
		{"/usr/local/bin/app", "/usr/local/Caskroom/app/0.1.3/app", "homebrew"},
		{"/home/linuxbrew/.linuxbrew/bin/app", "/home/linuxbrew/.linuxbrew/Cellar/app/0.1.3/bin/app", "homebrew"},
		{"/opt/homebrew/bin/app", "/opt/homebrew/bin/app", "homebrew"},
		{"/home/me/.local/bin/app", "/home/me/.local/bin/app", ""},
		{"/usr/local/bin/app", "/usr/local/bin/app", ""},
	} {
		if got := DetectInstallManager(tc.raw, tc.resolved); got != tc.want {
			t.Errorf("DetectInstallManager(%q, %q) = %q, want %q", tc.raw, tc.resolved, got, tc.want)
		}
	}
}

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

type upgradeProbeLifecycle struct {
	home    string
	state   string
	started atomic.Bool
}

func (l *upgradeProbeLifecycle) Start(context.Context) error {
	l.started.Store(true)
	return errors.New("should never wake during upgrade probe")
}
func (l *upgradeProbeLifecycle) Stop(context.Context) error    { return nil }
func (l *upgradeProbeLifecycle) Destroy(context.Context) error { return nil }
func (l *upgradeProbeLifecycle) Status(context.Context) (string, error) {
	if l.state != "" {
		return l.state, nil
	}
	return MachineRunning, nil
}
func (l *upgradeProbeLifecycle) Transport(context.Context, bool) (Transport, error) {
	return &upgradeLocalTransport{home: l.home}, nil
}

type upgradeLocalTransport struct{ home string }

func (tr *upgradeLocalTransport) Run(ctx context.Context, remote string, _ io.Reader) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", remote)
	cmd.Env = append(os.Environ(), "HOME="+tr.home)
	return cmd.Output()
}

func (tr *upgradeLocalTransport) Start(context.Context, string) (Proc, error) {
	return nil, errors.New("not implemented")
}

func (tr *upgradeLocalTransport) ReachHint() string { return "" }

func TestProbeHostsForUpgrade(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("POSIX shell host helper probe runs on Unix")
	}
	curHome := t.TempDir()
	oldHome := t.TempDir()
	preHome := t.TempDir()
	emptyHome := t.TempDir()

	writeFakeHelper := func(home, ver string) {
		dir := filepath.Join(home, ".local", "share", brand.Name, "bin", ver)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(dir, brand.HostBinary)
		if err := os.WriteFile(bin, []byte("#!/bin/sh\necho MUST_NOT_EXEC >&2; exit 99\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ver, filepath.Join(home, ".local", "share", brand.Name, "bin", "current")); err != nil {
			t.Fatal(err)
		}
	}
	writeFakeHelper(curHome, "0.2.0-deadbeef")
	writeFakeHelper(oldHome, "0.1.3-cafe0001")
	writeFakeHelper(preHome, "0.2.0-rc.1-deadbeef")

	stoppedLC := &upgradeProbeLifecycle{home: t.TempDir(), state: MachineStopped}
	RegisterProvider("upg-cur-test", func(Host) (Lifecycle, error) { return &upgradeProbeLifecycle{home: curHome}, nil })
	RegisterProvider("upg-old-test", func(Host) (Lifecycle, error) { return &upgradeProbeLifecycle{home: oldHome}, nil })
	RegisterProvider("upg-pre-test", func(Host) (Lifecycle, error) { return &upgradeProbeLifecycle{home: preHome}, nil })
	RegisterProvider("upg-empty-test", func(Host) (Lifecycle, error) { return &upgradeProbeLifecycle{home: emptyHome}, nil })
	RegisterProvider("upg-stop-test", func(Host) (Lifecycle, error) { return stoppedLC, nil })

	hosts := []Host{
		{Name: "fresh", Machine: &Machine{Provider: "upg-cur-test", ID: "c1"}},
		{Name: "older", Machine: &Machine{Provider: "upg-old-test", ID: "o1"}},
		{Name: "prerelease", Machine: &Machine{Provider: "upg-pre-test", ID: "p1"}},
		{Name: "blank", Machine: &Machine{Provider: "upg-empty-test", ID: "e1"}},
		{Name: "asleep", Machine: &Machine{Provider: "upg-stop-test", ID: "s1"}},
	}

	// Exact helper check (post-upgrade or up-to-date).
	got := ProbeHostsForUpgrade(context.Background(), hosts, "0.2.0-deadbeef", "0.2.0")
	if len(got) != 5 {
		t.Fatalf("len = %d, want 5", len(got))
	}
	if got[0].Status != HostUpgradeCurrent || got[0].Installed != "0.2.0-deadbeef" {
		t.Errorf("fresh = %+v", got[0])
	}
	if got[1].Status != HostUpgradeOutdated || got[1].Installed != "0.1.3-cafe0001" || got[1].Command != brand.Name+" host upgrade older" {
		t.Errorf("older = %+v", got[1])
	}
	if got[2].Status != HostUpgradeOutdated || got[2].Installed != "0.2.0-rc.1-deadbeef" {
		t.Errorf("prerelease = %+v", got[2])
	}
	if got[3].Status != HostUpgradeMissing || got[3].Command != brand.Name+" host upgrade blank" {
		t.Errorf("blank = %+v", got[3])
	}
	if got[4].Status != HostUpgradeStopped {
		t.Errorf("asleep = %+v", got[4])
	}
	if stoppedLC.started.Load() {
		t.Error("ProbeHostsForUpgrade woke a stopped host")
	}

	// Prefix check (--dry-run before downloading): 0.2.0-deadbeef matches 0.2.0,
	// whereas 0.1.3-cafe0001 and prerelease 0.2.0-rc.1-deadbeef are both outdated.
	dry := ProbeHostsForUpgrade(context.Background(), hosts[:3], "", "0.2.0")
	if dry[0].Status != HostUpgradeCurrent || dry[1].Status != HostUpgradeOutdated || dry[2].Status != HostUpgradeOutdated {
		t.Errorf("dry-run probe = %+v", dry)
	}
}

func TestInstallScriptShellPathHints(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("install.sh supports macOS and Linux")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	work := t.TempDir()
	keyPath, signerLine := makeTestReleaseSigner(t, work, "inst")

	const ver = "0.9.9"
	const tag = "v0.9.9"
	archiveName := fmt.Sprintf("%s_%s_%s_%s.tar.gz", brand.Name, ver, runtime.GOOS, runtime.GOARCH)
	archiveBytes := makeUpgradeTarGz(t, map[string][]byte{
		brand.Name: []byte("#!/bin/sh\necho ok\n"),
	})
	sumHex := sha256.Sum256(archiveBytes)
	sumsBytes := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sumHex[:]), archiveName))
	sigBytes := signTestChecksums(t, keyPath, sumsBytes)

	files := map[string][]byte{
		archiveName:         archiveBytes,
		"checksums.txt":     sumsBytes,
		"checksums.txt.sig": sigBytes,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if b, ok := files[name]; ok {
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	bashRC := "~/.bashrc"
	if runtime.GOOS == "darwin" {
		bashRC = "~/.bash_profile"
	}

	runInstall := func(t *testing.T, home, installDir, shellPath, extraPath string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "sh", scriptPath)
		pathEnv := os.Getenv("PATH")
		if extraPath != "" {
			pathEnv = extraPath + string(os.PathListSeparator) + pathEnv
		}
		cmd.Env = []string{
			"PATH=" + pathEnv,
			"HOME=" + home,
			"SHELL=" + shellPath,
			"INSTALL_DIR=" + installDir,
			"VERSION=" + tag,
			"BASE_URL=" + srv.URL,
			"SIGNERS=" + signerLine,
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("install.sh (SHELL=%q dir=%q): %v\n%s", shellPath, installDir, err, out)
		}
		return string(out)
	}

	fakeHome := filepath.Join(work, "home")
	defaultDir := filepath.Join(fakeHome, ".local", "bin")

	for _, tc := range []struct {
		name  string
		shell string
		wants []string
	}{
		{"fish", "/usr/bin/fish", []string{"fish_add_path $HOME/.local/bin"}},
		{"zsh", "/bin/zsh", []string{`echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc`, `export PATH="$HOME/.local/bin:$PATH"`}},
		{"bash", "/bin/bash", []string{`echo 'export PATH="$HOME/.local/bin:$PATH"' >> ` + bashRC, `export PATH="$HOME/.local/bin:$PATH"`}},
		{"sh", "/bin/sh", []string{`echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.profile`, `export PATH="$HOME/.local/bin:$PATH"`}},
		{"unset", "", []string{`echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.profile`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := runInstall(t, fakeHome, defaultDir, tc.shell, "")
			for _, want := range tc.wants {
				if !strings.Contains(out, want) {
					t.Errorf("SHELL=%q output lacks %q:\n%s", tc.shell, want, out)
				}
			}
		})
	}

	// Already on PATH: prints no PATH hint.
	t.Run("already-on-path", func(t *testing.T) {
		onPathDir := filepath.Join(work, "onpath")
		out := runInstall(t, fakeHome, onPathDir, "/bin/zsh", onPathDir)
		if strings.Contains(out, "to your PATH") {
			t.Errorf("printed PATH hint even though INSTALL_DIR is on PATH:\n%s", out)
		}
	})

	// Directory with spaces is safely quoted.
	t.Run("dir-with-spaces", func(t *testing.T) {
		spaceDir := filepath.Join(work, "my tools")
		out := runInstall(t, fakeHome, spaceDir, "/usr/bin/fish", "")
		if !strings.Contains(out, "fish_add_path '"+spaceDir+"'") {
			t.Errorf("fish spaced dir output:\n%s", out)
		}
		outBash := runInstall(t, fakeHome, spaceDir, "/bin/zsh", "")
		if !strings.Contains(outBash, `export PATH="`+spaceDir+`:$PATH"`) {
			t.Errorf("zsh spaced dir output:\n%s", outBash)
		}
	})
}
