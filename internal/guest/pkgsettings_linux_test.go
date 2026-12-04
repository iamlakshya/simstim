//go:build linux

package guest

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

func socketpairStream() ([2]int, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return [2]int{}, err
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	return fds, nil
}

// TestPackageSettingsGoEnvInBwrapSandbox runs the real `go env` command inside
// a bubblewrap sandbox with ApplyPackageSettings + ProxyEnv applied and checks
// spec 7.10's Go acceptance criteria plus guest-home pnpm and Bun files.
func TestPackageSettingsGoEnvInBwrapSandbox(t *testing.T) {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bwrap not installed")
	}
	goPath, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not installed")
	}

	probeCtx, probeCancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer probeCancel()
	if out, err := exec.CommandContext(probeCtx, bwrapPath, "--unshare-user", "--unshare-pid", "--unshare-net", "--ro-bind", "/", "/", "--", "/bin/true").CombinedOutput(); err != nil {
		t.Skipf("bwrap sandbox unavailable here: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	runInBwrap := func(t *testing.T, level, age string, userEnv map[string]string, shellCmd string) string {
		t.Helper()
		home := t.TempDir()
		base := []string{
			"HOME=/home/agent",
			"USER=agent",
			"PATH=/usr/local/bin:/usr/bin:/bin:" + filepath.Dir(goPath),
			"GOFLAGS=-mod=vendor",
			"GOPRIVATE=host-leak.example/*",
		}
		for k, v := range ProxyEnv("http://127.0.0.1:3128", agents.Agent{}) {
			base = append(base, k+"="+v)
		}
		env, err := ApplyPackageSettings(home, base, userEnv, PackageSettingsConfig{
			Level:         level,
			MinReleaseAge: age,
			Now:           time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
		})
		if err != nil {
			t.Fatalf("ApplyPackageSettings: %v", err)
		}

		args := []string{
			"--unshare-user",
			"--unshare-pid",
			"--unshare-ipc",
			"--unshare-uts",
			"--unshare-net",
			"--uid", "1000",
			"--gid", "1000",
			"--cap-drop", "ALL",
			"--die-with-parent",
			"--proc", "/proc",
			"--dev", "/dev",
			"--ro-bind", "/usr", "/usr",
			"--ro-bind", "/etc", "/etc",
			"--tmpfs", "/tmp",
			"--bind", home, "/home/agent",
			"--chdir", "/home/agent",
			"--clearenv",
		}
		for _, dir := range []string{"/bin", "/sbin", "/lib", "/lib64"} {
			if fi, serr := os.Lstat(dir); serr == nil {
				if fi.Mode()&os.ModeSymlink != 0 {
					if tgt, rerr := os.Readlink(dir); rerr == nil {
						args = append(args, "--symlink", tgt, dir)
					}
				} else if fi.IsDir() {
					args = append(args, "--ro-bind", dir, dir)
				}
			}
		}
		goDir := filepath.Dir(filepath.Dir(goPath))
		if !strings.HasPrefix(goPath, "/usr/") {
			args = append(args, "--ro-bind", goDir, goDir)
		}
		for _, kv := range env {
			if k, v, ok := strings.Cut(kv, "="); ok {
				args = append(args, "--setenv", k, v)
			}
		}
		args = append(args, "--", "/bin/sh", "-c", shellCmd)

		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, bwrapPath, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("bwrap failed: %v\n%s", err, string(out))
		}
		return string(out)
	}

	// 1. Guarded 7d: go env values match spec 7.10 and GOFLAGS is empty; home files exist.
	out := runInBwrap(t, api.PackageLevelGuarded, "7d", nil, `
set -eu
echo "GOTOOLCHAIN=$(go env GOTOOLCHAIN)"
echo "GOPROXY=$(go env GOPROXY)"
echo "GOSUMDB=$(go env GOSUMDB)"
echo "GOVCS=$(go env GOVCS)"
echo "GOFLAGS=$(go env GOFLAGS)"
echo "GOPRIVATE=$(go env GOPRIVATE)"
echo "NPM_AGE=${npm_config_min_release_age}"
echo "NPM_SCRIPTS=${npm_config_ignore_scripts}"
echo "NPM_PROXY=${npm_config_https_proxy}"
echo "CARGO_PROXY=${CARGO_HTTP_PROXY}"
echo "YARN_AGE=${YARN_NPM_MINIMAL_AGE_GATE}"
echo "YARN_SCRIPTS=${YARN_ENABLE_SCRIPTS}"
echo "PIP_AGE=${PIP_UPLOADED_PRIOR_TO}"
echo "UV_AGE=${UV_EXCLUDE_NEWER}"
echo "PNPM_FILE=$(cat /home/agent/.config/pnpm/config.yaml | tr '\n' '|')"
echo "BUN_FILE=$(cat /home/agent/.bunfig.toml | tr '\n' '|')"
`)
	for _, want := range []string{
		"GOTOOLCHAIN=local",
		"GOPROXY=https://proxy.golang.org",
		"GOSUMDB=sum.golang.org",
		"GOVCS=*:off",
		"GOFLAGS=\n",
		"GOPRIVATE=\n",
		"NPM_AGE=7",
		"NPM_SCRIPTS=true",
		"NPM_PROXY=http://127.0.0.1:3128",
		"CARGO_PROXY=http://127.0.0.1:3128",
		"YARN_AGE=10080",
		"YARN_SCRIPTS=false",
		"PIP_AGE=2026-11-21T12:00:00Z",
		"UV_AGE=2026-11-21T12:00:00Z",
		"PNPM_FILE=ignoreScripts: true|minimumReleaseAge: 10080|",
		"BUN_FILE=[install]|ignoreScripts = true|minimumReleaseAge = 604800|",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("guarded sandbox output missing %q:\n%s", want, out)
		}
	}

	// 2. sandbox.env overrides win inside the sandbox.
	overrideOut := runInBwrap(t, api.PackageLevelStrict, "7d", map[string]string{
		"GOPROXY":                   "https://corp.example/go",
		"GOPRIVATE":                 "corp.example/*",
		"npm_config_ignore_scripts": "false",
	}, `
set -eu
echo "GOPROXY=$(go env GOPROXY)"
echo "GOPRIVATE=$(go env GOPRIVATE)"
echo "NPM_SCRIPTS=${npm_config_ignore_scripts}"
echo "PIP_BIN=${PIP_ONLY_BINARY}"
echo "UV_NB=${UV_NO_BUILD}"
`)
	for _, want := range []string{
		"GOPROXY=https://corp.example/go",
		"GOPRIVATE=corp.example/*",
		"NPM_SCRIPTS=false",
		"PIP_BIN=:all:",
		"UV_NB=1",
	} {
		if !strings.Contains(overrideOut, want) {
			t.Errorf("strict+override sandbox output missing %q:\n%s", want, overrideOut)
		}
	}

	// 3. off level writes no home files and no guard variables, while keeping proxy variables.
	offOut := runInBwrap(t, api.PackageLevelOff, "7d", nil, `
set -eu
test ! -e /home/agent/.config/pnpm/config.yaml
test ! -e /home/agent/.bunfig.toml
echo "NPM_SCRIPTS=${npm_config_ignore_scripts:-unset}"
echo "HTTPS_PROXY=${HTTPS_PROXY}"
echo "CARGO_PROXY=${CARGO_HTTP_PROXY}"
echo "OFF_OK"
`)
	for _, want := range []string{
		"NPM_SCRIPTS=unset",
		"HTTPS_PROXY=http://127.0.0.1:3128",
		"CARGO_PROXY=http://127.0.0.1:3128",
		"OFF_OK",
	} {
		if !strings.Contains(offOut, want) {
			t.Errorf("off sandbox output missing %q:\n%s", want, offOut)
		}
	}
}

// TestGuestInitAppliesPackageSettingsEndToEnd proves wall-init (RunConn)
// applies package manager settings when handling a ctl "start" request.
func TestGuestInitAppliesPackageSettingsEndToEnd(t *testing.T) {
	// Re-exec this test binary as the host helper (TestMain handles wall-init
	// and holder) so the test never compiles cmd/host under a deadline.
	bin, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	// Run `<helper> wall-init` over a real socketpair so os.Executable() inside
	// wall-init resolves to the helper binary.
	fds, err := socketpairStream()
	if err != nil {
		t.Fatal(err)
	}
	supFile := os.NewFile(uintptr(fds[0]), "sup")
	guestFile := os.NewFile(uintptr(fds[1]), "guest")

	runDir := filepath.Join(t.TempDir(), "run")
	guestHome := filepath.Join(t.TempDir(), "home")
	workDir := filepath.Join(t.TempDir(), "work")
	for _, d := range []string{runDir, guestHome, workDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.CommandContext(ctx, bin, "wall-init")
	cmd.ExtraFiles = []*os.File{guestFile}
	cmd.Env = append(os.Environ(),
		brand.Env("GUEST_RUN_DIR")+"="+runDir,
		brand.Env("GUEST_HELPER")+"=",
	)
	if err := cmd.Start(); err != nil {
		_ = supFile.Close()
		_ = guestFile.Close()
		t.Fatalf("start wall-init: %v", err)
	}
	_ = guestFile.Close()
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()
	defer func() {
		// Let wall-init stop and reap its guest holder so the holder cannot
		// recreate runDir after t.TempDir() cleans up.
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-waitDone:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-waitDone
		}
	}()

	conn, err := net.FileConn(supFile)
	_ = supFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	sess := link.New(conn, link.Supervisor, link.Options{})
	defer func() { _ = sess.Close() }()

	ctl, err := sess.Open(ctx, link.KindCtl, nil)
	if err != nil {
		t.Fatalf("open ctl: %v", err)
	}
	w := proto.NewWriter(ctl)
	r := bufio.NewReader(ctl)

	outFile := filepath.Join(workDir, "env.txt")
	outTmp := outFile + ".tmp"
	argsBytes, _ := json.Marshal(StartReq{
		Session:         "pkginit1",
		Name:            "pkg",
		Agent:           "shell",
		Argv:            []string{"/bin/sh", "-c", "env > " + outTmp + " && mv " + outTmp + " " + outFile + "; sleep 60"},
		Env:             []string{"HOME=" + guestHome, "PATH=/usr/local/bin:/usr/bin:/bin", "TERM=xterm-256color"},
		Cwd:             workDir,
		Term:            "xterm-256color",
		Cols:            80,
		Rows:            24,
		PackageManagers: api.PackageLevelStrict,
		MinReleaseAge:   "7d",
		UserEnv:         []string{"npm_config_ignore_scripts=false"},
	})
	if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "start", Args: argsBytes}); err != nil {
		t.Fatal(err)
	}
	for {
		f, err := proto.Read(r)
		if err != nil {
			t.Fatalf("read start response: %v", err)
		}
		if f.Type != proto.TResponse {
			continue
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatal(err)
		}
		if !resp.OK {
			t.Fatalf("start failed: %+v", resp.Error)
		}
		break
	}

	// Wait for the agent shell to write env.txt atomically.
	var envText string
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		b, rerr := os.ReadFile(outFile)
		if rerr == nil && len(b) > 0 {
			envText = string(b)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if envText == "" {
		t.Fatalf("timed out waiting for agent env file %s", outFile)
	}
	for _, want := range []string{
		"npm_config_ignore_scripts=false",
		"npm_config_min_release_age=7",
		"YARN_ENABLE_SCRIPTS=false",
		"YARN_NPM_MINIMAL_AGE_GATE=10080",
		"PIP_ONLY_BINARY=:all:",
		"UV_NO_BUILD=1",
		"GOTOOLCHAIN=local",
		"GOPROXY=https://proxy.golang.org",
		"GOSUMDB=sum.golang.org",
		"GOVCS=*:off",
	} {
		if !strings.Contains(envText, want) {
			t.Errorf("agent env missing %q:\n%s", want, envText)
		}
	}
	if strings.Contains(envText, "\nGOFLAGS=") {
		t.Errorf("agent env unexpectedly set GOFLAGS:\n%s", envText)
	}
	pnpmBytes, err := os.ReadFile(filepath.Join(guestHome, ".config", "pnpm", "config.yaml"))
	if err != nil || !strings.Contains(string(pnpmBytes), "minimumReleaseAge: 10080") {
		t.Errorf("pnpm config.yaml = %q, err=%v", string(pnpmBytes), err)
	}
	bunBytes, err := os.ReadFile(filepath.Join(guestHome, ".bunfig.toml"))
	if err != nil || !strings.Contains(string(bunBytes), "minimumReleaseAge = 604800") {
		t.Errorf(".bunfig.toml = %q, err=%v", string(bunBytes), err)
	}

	stopArgs, _ := json.Marshal(StopReq{GraceMS: 1000})
	_ = w.WriteJSON(proto.TRequest, proto.Request{ID: 2, Op: "stop", Args: stopArgs})
}
