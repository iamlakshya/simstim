package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

type signedReleaseFixture struct {
	server        *httptest.Server
	signerLine    string
	tag           string
	ver           string
	archiveName   string
	execPath      string
	upgradeLog    string
	downloadCalls atomic.Int32
	apiCalls      atomic.Int32
	corruptSig    atomic.Bool
}

func newSignedReleaseFixture(t *testing.T) *signedReleaseFixture {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("upgrade CLI tests target macOS and Linux")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	const ver = "0.2.0"
	const newHelper = "0.2.0-deadbeef"

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "relkey")
	if out, err := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, out)
	}
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pubFields := strings.Fields(string(pub))
	signerLine := fmt.Sprintf(`release namespaces="file" %s %s`, pubFields[0], pubFields[1])

	tag := "v" + ver
	archiveName := fmt.Sprintf("%s_%s_%s_%s.tar.gz", brand.Name, ver, runtime.GOOS, runtime.GOARCH)
	upgradeLog := filepath.Join(dir, "upgraded-hosts.log")

	// Mock upgraded binary implementing `version --json` and `host upgrade <host>`.
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "version" ] && [ "$2" = "--json" ]; then
  printf '{"v":1,"version":"%s","protocol":"1.0","helper":"%s"}\n'
  exit 0
fi
if [ "$1" = "host" ] && [ "$2" = "upgrade" ]; then
  printf '%%s\n' "$3" >> %q
  printf 'Installed helper %s on %%s.\n' "$3" >&2
  exit 0
fi
exit 1
`, ver, newHelper, upgradeLog, newHelper)

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{
		Name:     brand.Name,
		Mode:     0o755,
		Size:     int64(len(script)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(script)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	archiveBytes := buf.Bytes()
	sumHex := sha256.Sum256(archiveBytes)
	sumsBytes := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sumHex[:]), archiveName))

	sumsFile := filepath.Join(dir, "checksums.txt")
	if err := os.WriteFile(sumsFile, sumsBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-Y", "sign", "-n", "file", "-f", keyPath, sumsFile).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen sign: %v: %s", err, out)
	}
	sigBytes, err := os.ReadFile(sumsFile + ".sig")
	if err != nil {
		t.Fatal(err)
	}

	execPath := filepath.Join(dir, brand.Name)
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\necho old-binary\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	fx := &signedReleaseFixture{
		signerLine:  signerLine,
		tag:         tag,
		ver:         ver,
		archiveName: archiveName,
		execPath:    execPath,
		upgradeLog:  upgradeLog,
	}
	fx.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/app/releases/latest":
			fx.apiCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{"tag_name": tag})
		case "/dl/" + tag + "/checksums.txt":
			fx.downloadCalls.Add(1)
			_, _ = w.Write(sumsBytes)
		case "/dl/" + tag + "/checksums.txt.sig":
			fx.downloadCalls.Add(1)
			if fx.corruptSig.Load() {
				_, _ = w.Write([]byte("not a valid signature\n"))
				return
			}
			_, _ = w.Write(sigBytes)
		case "/dl/" + tag + "/" + archiveName:
			fx.downloadCalls.Add(1)
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fx.server.Close)
	return fx
}

func (fx *signedReleaseFixture) hook(t *testing.T, curVer, execPath string) {
	t.Helper()
	prev := upgradeOptionsHook
	upgradeOptionsHook = func(opts client.UpgradeOptions) client.UpgradeOptions {
		opts.CurrentVersion = curVer
		opts.APIBaseURL = fx.server.URL
		opts.DownloadBase = fx.server.URL + "/dl"
		opts.Repo = "acme/app"
		opts.Signers = fx.signerLine
		opts.ExecPath = execPath
		return opts
	}
	t.Cleanup(func() { upgradeOptionsHook = prev })
}

func addUpgradeTestHost(t *testing.T, name, helperVer string) {
	t.Helper()
	home := t.TempDir()
	if helperVer != "" {
		dir := filepath.Join(home, ".local", "share", brand.Name, "bin", helperVer)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, brand.HostBinary), []byte("#!/bin/sh\nexit 99\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(helperVer, filepath.Join(home, ".local", "share", brand.Name, "bin", "current")); err != nil {
			t.Fatal(err)
		}
	}
	prov := "upg-cli-" + name + "-" + filepath.Base(home)
	client.RegisterProvider(prov, func(client.Host) (client.Lifecycle, error) {
		return &localShellLifecycle{home: home}, nil
	})
	if err := saveHost(context.Background(), client.Host{
		Name:    name,
		Machine: &client.Machine{Provider: prov, ID: "id-" + name},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeDryRunTextAndJSON(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("NO_COLOR", "1")

	fx := newSignedReleaseFixture(t)
	fx.hook(t, "0.1.3", fx.execPath)

	addUpgradeTestHost(t, "oldbox", "0.1.3-cafe0001")
	addUpgradeTestHost(t, "freshbox", "0.2.0-deadbeef")
	addUpgradeTestHost(t, "emptybox", "")

	origBin, err := os.ReadFile(fx.execPath)
	if err != nil {
		t.Fatal(err)
	}

	// Plain text --dry-run.
	out, errOut, code := mainRun(t, "upgrade", "--dry-run")
	if code != 0 || out != "" {
		t.Fatalf("upgrade --dry-run: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	for _, want := range []string{
		"Dry run: would upgrade " + brand.Name + " from 0.1.3 to v0.2.0",
		"oldbox", "0.1.3-cafe0001",
		"emptybox", "no helper installed",
		brand.Name + " host upgrade oldbox",
		brand.Name + " host upgrade emptybox",
	} {
		if !strings.Contains(errOut, want) {
			t.Errorf("upgrade --dry-run stderr lacks %q:\n%s", want, errOut)
		}
	}
	if fx.downloadCalls.Load() != 0 {
		t.Errorf("--dry-run made %d download requests, want 0", fx.downloadCalls.Load())
	}

	// --dry-run --json validates against the registered upgrade schema.
	jsonOut, jsonErr, code := mainRun(t, "upgrade", "--dry-run", "--json")
	if code != 0 || jsonErr != "" {
		t.Fatalf("upgrade --dry-run --json: code=%d stderr=%q stdout=%q", code, jsonErr, jsonOut)
	}
	if err := schema.ValidateCLIOutput("upgrade", []byte(jsonOut)); err != nil {
		t.Fatalf("upgrade --dry-run --json failed schema: %v\n%s", err, jsonOut)
	}
	var res schema.UpgradeResult
	if err := json.Unmarshal([]byte(jsonOut), &res); err != nil {
		t.Fatal(err)
	}
	if !res.DryRun || res.Action != client.UpgradeActionAvailable || res.TargetTag != "v0.2.0" || len(res.Hosts) != 3 {
		t.Fatalf("unexpected dry-run result: %+v", res)
	}
	if fx.downloadCalls.Load() != 0 {
		t.Errorf("--dry-run --json made %d download requests, want 0", fx.downloadCalls.Load())
	}
	afterBin, _ := os.ReadFile(fx.execPath)
	if !bytes.Equal(origBin, afterBin) {
		t.Error("--dry-run modified the client binary")
	}
}

func TestUpgradeLiveReplacesBinaryAndUpgradesHosts(t *testing.T) {
	t.Run("no-input upgrades client and lists hosts without running host upgrade", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		t.Setenv("NO_COLOR", "1")

		fx := newSignedReleaseFixture(t)
		fx.hook(t, "0.1.3", fx.execPath)
		addUpgradeTestHost(t, "ha", "0.1.3-oldhash1")

		out, errOut, code := mainRun(t, "upgrade", "--no-input")
		if code != 0 || out != "" {
			t.Fatalf("upgrade --no-input: code=%d out=%q err=%q", code, out, errOut)
		}
		for _, want := range []string{
			"Upgraded " + brand.Name + " from 0.1.3 to v0.2.0",
			"signature and checksum verified",
			"ha",
			brand.Name + " host upgrade ha",
		} {
			if !strings.Contains(errOut, want) {
				t.Errorf("stderr lacks %q:\n%s", want, errOut)
			}
		}
		if _, err := os.Stat(fx.upgradeLog); !os.IsNotExist(err) {
			t.Error("upgrade --no-input without -y ran host upgrade unexpectedly")
		}
	})

	t.Run("yes and json upgrades client and runs new binary host upgrade", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		t.Setenv("NO_COLOR", "1")

		fx := newSignedReleaseFixture(t)
		fx.hook(t, "0.1.3", fx.execPath)
		addUpgradeTestHost(t, "ha", "0.1.3-cafe0001")
		addUpgradeTestHost(t, "cur", "0.2.0-deadbeef")

		out, errOut, code := mainRun(t, "upgrade", "-y", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("upgrade -y --json: code=%d err=%q out=%q", code, errOut, out)
		}
		if err := schema.ValidateCLIOutput("upgrade", []byte(out)); err != nil {
			t.Fatalf("schema failed: %v\n%s", err, out)
		}
		var res schema.UpgradeResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatal(err)
		}
		if res.Action != client.UpgradeActionUpgraded || !res.Verified || res.Helper != "0.2.0-deadbeef" {
			t.Fatalf("unexpected result: %+v", res)
		}
		byHost := map[string]schema.UpgradeHost{}
		for _, h := range res.Hosts {
			byHost[h.Host] = h
		}
		if byHost["ha"].Status != client.HostUpgradeUpgraded || byHost["cur"].Status != client.HostUpgradeCurrent {
			t.Fatalf("unexpected host statuses: %+v", byHost)
		}
		logged, err := os.ReadFile(fx.upgradeLog)
		if err != nil || strings.TrimSpace(string(logged)) != "ha" {
			t.Fatalf("new binary host upgrade log = %q (err=%v), want ha", logged, err)
		}
	})

	t.Run("interactive confirm yes runs host upgrade and no skips it", func(t *testing.T) {
		for _, answer := range []string{"y", "n"} {
			t.Run("answer-"+answer, func(t *testing.T) {
				t.Setenv("XDG_CONFIG_HOME", t.TempDir())
				t.Setenv("XDG_CACHE_HOME", t.TempDir())
				t.Setenv("XDG_STATE_HOME", t.TempDir())
				t.Setenv("NO_COLOR", "1")
				t.Setenv(noInputEnv, "")

				fx := newSignedReleaseFixture(t)
				fx.hook(t, "0.1.3", fx.execPath)
				addUpgradeTestHost(t, "ha", "0.1.3-oldhash1")

				term, done := inTerminal(t, "upgrade")
				term.WaitFor("host upgrade ha now?")
				term.Type(answer + "\r")
				if err := wait(t, done); err != nil {
					t.Fatalf("upgrade (%s): %v\n%s", answer, err, term.Output())
				}
				logged, err := os.ReadFile(fx.upgradeLog)
				if answer == "y" {
					if err != nil || strings.TrimSpace(string(logged)) != "ha" {
						t.Fatalf("answer y: upgradeLog = %q (%v), want ha", logged, err)
					}
				} else {
					if !os.IsNotExist(err) {
						t.Fatalf("answer n: upgradeLog unexpectedly exists: %q", logged)
					}
				}
			})
		}
	})
}

func TestUpgradeAlreadyUpToDateAndFailClosedAndHomebrew(t *testing.T) {
	t.Run("already up to date skips download but still checks hosts", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		t.Setenv("NO_COLOR", "1")

		fx := newSignedReleaseFixture(t)
		fx.hook(t, "0.2.0", fx.execPath)
		addUpgradeTestHost(t, "ha", "0.1.0-ancient")

		out, errOut, code := mainRun(t, "upgrade", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("upgrade --json (up to date): code=%d err=%q out=%q", code, errOut, out)
		}
		if fx.downloadCalls.Load() != 0 {
			t.Errorf("up-to-date upgrade made %d download calls, want 0", fx.downloadCalls.Load())
		}
		var res schema.UpgradeResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatal(err)
		}
		if res.Action != client.UpgradeActionUpToDate || res.Verified || len(res.Hosts) != 1 || res.Hosts[0].Status != client.HostUpgradeOutdated {
			t.Fatalf("unexpected up-to-date result: %+v", res)
		}
	})

	t.Run("bad signature fails closed leaving binary intact", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		t.Setenv("NO_COLOR", "1")

		fx := newSignedReleaseFixture(t)
		fx.corruptSig.Store(true)
		fx.hook(t, "0.1.3", fx.execPath)
		before, _ := os.ReadFile(fx.execPath)

		out, errOut, code := mainRun(t, "upgrade", "--json")
		if code != 5 || out != "" {
			t.Fatalf("bad sig: code=%d (want 5) out=%q err=%q", code, out, errOut)
		}
		if err := schema.Validate("error", []byte(errOut)); err != nil {
			t.Fatalf("bad sig error line invalid: %v\n%s", err, errOut)
		}
		after, _ := os.ReadFile(fx.execPath)
		if !bytes.Equal(before, after) {
			t.Error("bad signature modified the binary on disk")
		}
	})

	t.Run("homebrew binary is refused live and reported in dry-run", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		t.Setenv("NO_COLOR", "1")

		fx := newSignedReleaseFixture(t)
		brewPath := "/opt/homebrew/Caskroom/" + brand.Name + "/0.1.3/" + brand.Name
		fx.hook(t, "0.1.3", brewPath)

		got, code := lineErr(t, "upgrade")
		if code != 5 || !strings.Contains(got, "managed by Homebrew") || !strings.Contains(got, "Try: brew upgrade --cask "+brand.Name) {
			t.Fatalf("homebrew live upgrade: code=%d\n%s", code, got)
		}

		out, errOut, code := mainRun(t, "upgrade", "--dry-run", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("homebrew dry-run --json: code=%d err=%q out=%q", code, errOut, out)
		}
		if err := schema.ValidateCLIOutput("upgrade", []byte(out)); err != nil {
			t.Fatalf("homebrew dry-run schema failed: %v\n%s", err, out)
		}
		var res schema.UpgradeResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatal(err)
		}
		if res.Action != client.UpgradeActionManagedExternally || res.ManagedBy != "homebrew" {
			t.Fatalf("unexpected homebrew dry-run result: %+v", res)
		}
	})

	t.Run("host upgrade failure reports structured JSON with exit 1 and plain error with hint", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		t.Setenv("NO_COLOR", "1")

		fx := newSignedReleaseFixture(t)
		fx.hook(t, "0.2.0", fx.execPath)
		addUpgradeTestHost(t, "badhost", "0.1.0-ancient")

		prevExec := upgradeHostExec
		upgradeHostExec = func(context.Context, *cobra.Command, string, bool, string, bool) error {
			return fmt.Errorf("ssh connection closed")
		}
		t.Cleanup(func() { upgradeHostExec = prevExec })

		out, errOut, code := mainRun(t, "upgrade", "-y", "--json")
		if code != 1 || errOut != "" {
			t.Fatalf("upgrade -y --json fail: code=%d (want 1) err=%q out=%q", code, errOut, out)
		}
		if err := schema.ValidateCLIOutput("upgrade", []byte(out)); err != nil {
			t.Fatalf("failed host upgrade JSON invalid: %v\n%s", err, out)
		}
		var res schema.UpgradeResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatal(err)
		}
		if len(res.Hosts) != 1 || res.Hosts[0].Status != client.HostUpgradeFailed || !strings.Contains(res.Hosts[0].Error, "ssh connection closed") {
			t.Fatalf("unexpected failed host result: %+v", res.Hosts)
		}

		_, errOut, code = mainRun(t, "upgrade", "-y")
		if code != 1 || !strings.Contains(errOut, "host upgrade failed for badhost") || !strings.Contains(errOut, "Try: "+brand.Name+" host upgrade badhost") {
			t.Fatalf("upgrade -y plain fail: code=%d err=%q", code, errOut)
		}
	})

	t.Run("no phone-home from other commands", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		t.Setenv("NO_COLOR", "1")

		fx := newSignedReleaseFixture(t)
		fx.hook(t, "0.1.3", fx.execPath)

		for _, args := range [][]string{{"version"}, {"version", "--json"}, {"config", "path"}, {"--help"}} {
			if _, _, code := mainRun(t, args...); code != 0 {
				t.Fatalf("%v exited %d", args, code)
			}
		}
		if fx.apiCalls.Load() != 0 || fx.downloadCalls.Load() != 0 {
			t.Errorf("non-upgrade commands touched release endpoints: api=%d dl=%d", fx.apiCalls.Load(), fx.downloadCalls.Load())
		}
	})
}

func TestUpgradeWarnsWhenProbingUpgradedBinaryFails(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("upgrade CLI tests target macOS and Linux")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("NO_COLOR", "1")

	const ver = "0.2.0"
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "relkey")
	if out, err := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, out)
	}
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pubFields := strings.Fields(string(pub))
	signerLine := fmt.Sprintf(`release namespaces="file" %s %s`, pubFields[0], pubFields[1])
	tag := "v" + ver
	archiveName := fmt.Sprintf("%s_%s_%s_%s.tar.gz", brand.Name, ver, runtime.GOOS, runtime.GOARCH)
	brokenBin := "#!/bin/sh\necho broken >&2\nexit 1\n"

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: brand.Name, Mode: 0o755, Size: int64(len(brokenBin)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(brokenBin)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	archiveBytes := buf.Bytes()
	sumHex := sha256.Sum256(archiveBytes)
	sumsBytes := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sumHex[:]), archiveName))
	sumsFile := filepath.Join(dir, "checksums.txt")
	if err := os.WriteFile(sumsFile, sumsBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-Y", "sign", "-n", "file", "-f", keyPath, sumsFile).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen sign: %v: %s", err, out)
	}
	sigBytes, err := os.ReadFile(sumsFile + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	execPath := filepath.Join(dir, brand.Name)
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/app/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]string{"tag_name": tag})
		case "/dl/" + tag + "/checksums.txt":
			_, _ = w.Write(sumsBytes)
		case "/dl/" + tag + "/checksums.txt.sig":
			_, _ = w.Write(sigBytes)
		case "/dl/" + tag + "/" + archiveName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	prev := upgradeOptionsHook
	upgradeOptionsHook = func(opts client.UpgradeOptions) client.UpgradeOptions {
		opts.CurrentVersion = "0.1.3"
		opts.APIBaseURL = srv.URL
		opts.DownloadBase = srv.URL + "/dl"
		opts.Repo = "acme/app"
		opts.Signers = signerLine
		opts.ExecPath = execPath
		return opts
	}
	t.Cleanup(func() { upgradeOptionsHook = prev })

	out, errOut, code := mainRun(t, "upgrade", "--json")
	if code != 0 {
		t.Fatalf("upgrade --json exited %d: stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(errOut, `"code":"upgrade_probe_failed"`) {
		t.Fatalf("upgrade --json missing upgrade_probe_failed warning on stderr:\n%s", errOut)
	}
}
