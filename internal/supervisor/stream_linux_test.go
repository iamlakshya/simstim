//go:build linux

package supervisor_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/sshserve"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/image/imagetest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

func TestProcessWallSFTPExecAndPullEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	probe := process.Driver{}.Probe(ctx)
	if !probe.OK {
		t.Skipf("process wall unavailable: %s (%s)", probe.Reason, probe.Fix)
	}

	// Build cmd/host BEFORE hosttest.New(t) (which replaces PATH) and pin its
	// version to the test binary's version.Version so internal/link's version
	// check passes against our in-process supervisor.
	helperBin := filepath.Join(t.TempDir(), brand.HostBinary)
	ldflags := "-X github.com/iamlakshya/" + brand.Name + "/internal/version.Version=" + version.Version
	buildCmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-ldflags", ldflags, "-o", helperBin, "../../cmd/host")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/host: %v\n%s", err, out)
	}

	th := hosttest.New(t)
	h, tr := th.ClientHost("box")
	seededImg, _ := imagetest.SeedStore(t, paths.ImagesDir(), append(append([]string(nil), imagetest.CoreTools...), "git"))

	wsHost := filepath.Join(th.Home, "m1")
	if err := os.MkdirAll(wsHost, 0o700); err != nil {
		t.Fatal(err)
	}
	// Make wsHost a git repo so pull works too.
	if _, err := exec.LookPath("git"); err == nil {
		gitRun := func(dir string, args ...string) {
			t.Helper()
			cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
				"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
		gitRun(wsHost, "init", "-q", "-b", "feature-m1")
		if err := os.WriteFile(filepath.Join(wsHost, "README.md"), []byte("v1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		gitRun(wsHost, "add", "README.md")
		gitRun(wsHost, "commit", "-q", "-m", "initial")
	}

	const id = "pwsf2345"
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "m1",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "sleep 60"}},
		Cwd:       "/work/m1",
		Env: []string{
			"HOME=" + process.GuestHome,
			"USER=agent",
			"LOGNAME=agent",
			"LANG=C.UTF-8",
			"PATH=/usr/local/bin:/usr/bin:/bin",
			"TERM=xterm-256color",
			"HTTP_PROXY=" + process.GuestProxyURL,
			"HTTPS_PROXY=" + process.GuestProxyURL,
			"NO_PROXY=localhost,127.0.0.1,::1",
		},
		Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:    host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status: host.Status{State: host.StateStarting, Since: now},
		Image: &host.ManifestImage{
			Ref:            seededImg.Ref,
			Digest:         seededImg.Digest,
			PlatformDigest: seededImg.PlatformDigest,
			RootHash:       seededImg.RootHash,
		},
		Wall: &host.WallRecord{
			Level:          "process",
			Driver:         process.DriverName,
			Version:        probe.Version,
			Preset:         string(egress.PresetLocked),
			WorkspaceHost:  wsHost,
			WorkspaceGuest: "/work/m1",
			At:             now,
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	sb := supervisor.NewProcessSandbox(id, helperBin, m)
	supDone := make(chan error, 1)
	go func() {
		supDone <- supervisor.RunWith(id, sb, supervisor.Options{
			HeartbeatTimeout: 10 * time.Second,
			TickInterval:     200 * time.Millisecond,
			StopGrace:        3 * time.Second,
			EgressExe:        helperBin,
		})
	}()
	t.Cleanup(func() {
		_, _ = host.HolderRequest(id, "kill", nil, 5*time.Second)
		select {
		case <-supDone:
		case <-time.After(10 * time.Second):
		}
		_ = os.RemoveAll(paths.SessionDir(id))
	})

	hosttest.WaitFor(t, 15*time.Second, "process-wall supervisor working", func() bool {
		lm, err := host.LoadManifest(id)
		return err == nil && lm.Status.State != host.StateStarting
	})

	// 1. Copy a file and a folder into /work/m1 and back out over SFTP inside bwrap.
	sess := &client.Session{ID: id, Name: "m1", Cwd: "/work/m1", Wall: &api.WallInfo{Level: "process"}}
	sc, closer, err := client.OpenSessionSFTP(ctx, h, sess)
	if err != nil {
		t.Fatalf("OpenSessionSFTP(process wall): %v", err)
	}
	defer closer.Close()

	wd, err := sc.Getwd()
	if err != nil || wd != "/work/m1" {
		t.Fatalf("process-wall sftp Getwd = %q (%v), want /work/m1", wd, err)
	}
	// Verify SFTP inside the wall cannot read host-only /etc/shadow.
	if _, err := sc.Open("/etc/shadow"); err == nil {
		t.Fatal("SFTP inside process wall opened /etc/shadow!")
	}

	laptopDir := t.TempDir()
	inFile := filepath.Join(laptopDir, "in.txt")
	if err := os.WriteFile(inFile, []byte("hello-process-wall\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CopyToSFTP(sc, inFile, "in.txt", client.CopyOptions{}); err != nil {
		t.Fatalf("CopyToSFTP in.txt: %v", err)
	}
	dirSrc := filepath.Join(laptopDir, "tree")
	if err := os.MkdirAll(filepath.Join(dirSrc, "d1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirSrc, "d1", "leaf.txt"), []byte("leaf-data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CopyToSFTP(sc, dirSrc, "tree", client.CopyOptions{}); err != nil {
		t.Fatalf("CopyToSFTP tree: %v", err)
	}
	outDir := filepath.Join(laptopDir, "out")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CopyFromSFTP(sc, "in.txt", outDir, client.CopyOptions{}); err != nil {
		t.Fatalf("CopyFromSFTP in.txt: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(outDir, "in.txt")); err != nil || string(b) != "hello-process-wall\n" {
		t.Fatalf("out/in.txt = %q, %v", b, err)
	}

	// Verify walled P5.2 rules on the live bubblewrap sandbox: ~/ -> /home/agent/,
	// four-folder scope (/work, /home/agent, /tmp, /mnt), ".." refusal and cp_max.
	walledOpt := client.CopyOptions{
		RemoteHome:         client.GuestHomeDir,
		AllowedRemoteRoots: client.WalledCPRoots(),
	}
	noteSrc := filepath.Join(laptopDir, "notes.md")
	if err := os.WriteFile(noteSrc, []byte("guest-home-note\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CopyToSFTP(sc, noteSrc, "~/notes.md", walledOpt); err != nil {
		t.Fatalf("CopyToSFTP ~/notes.md: %v", err)
	}
	if _, err := client.CopyFromSFTP(sc, "~/notes.md", outDir, walledOpt); err != nil {
		t.Fatalf("CopyFromSFTP ~/notes.md: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(outDir, "notes.md")); err != nil || string(b) != "guest-home-note\n" {
		t.Fatalf("out/notes.md = %q, %v", b, err)
	}
	var ue *client.UserError
	if _, err := client.CopyFromSFTP(sc, "/etc/passwd", outDir, walledOpt); !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("CopyFromSFTP /etc/passwd = %v, want cp_path", err)
	}
	if _, err := client.CopyFromSFTP(sc, "../etc/passwd", outDir, walledOpt); !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("CopyFromSFTP ../etc/passwd = %v, want cp_path", err)
	}
	smallCap := walledOpt
	smallCap.MaxBytes = 4
	if _, err := client.CopyFromSFTP(sc, "~/notes.md", outDir, smallCap); !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("CopyFromSFTP over cp_max = %v, want cp_too_big", err)
	}

	// 2. Run exec inside the process wall and verify uid=1000, pwd=/work/m1, and copied files are visible.
	backend := &client.SessionSSHBackend{Host: h, SessionID: id, Transport: tr, Walled: true}
	es, err := backend.StartExec(ctx, api.SSHExecArgs{Command: `printf '%s|%s|%s|%s\n' "$(id -u)" "$(pwd)" "$(cat /work/m1/in.txt)" "$(cat /work/m1/tree/d1/leaf.txt)"`})
	if err != nil {
		t.Fatalf("StartExec inside process wall: %v", err)
	}
	_ = es.Stdin().Close()
	execOut, _ := io.ReadAll(es.Stdout())
	execCode, _ := es.Wait()
	_ = es.Close()
	if execCode != 0 || string(execOut) != "1000|/work/m1|hello-process-wall|leaf-data\n" {
		t.Fatalf("process-wall exec code=%d out=%q", execCode, execOut)
	}

	// 3. Pull the walled session's git branch into a local repo via PullBundleOn.
	if _, err := exec.LookPath("git"); err == nil {
		localRepo := t.TempDir()
		initLocal := exec.CommandContext(ctx, "git", "-C", localRepo, "init", "-q", "-b", "main")
		if out, err := initLocal.CombinedOutput(); err != nil {
			t.Fatalf("git init local: %v\n%s", err, out)
		}
		res, err := client.PullBundleOn(ctx, tr, h, sess, client.PullBundleOptions{
			LocalRepo: localRepo,
			Into:      "pulled-m1",
		})
		if err != nil {
			t.Fatalf("PullBundleOn(process wall): %v", err)
		}
		if res.Branch != "feature-m1" || res.Into != "pulled-m1" {
			t.Fatalf("PullBundleOn result = %+v", res)
		}
		show := exec.CommandContext(ctx, "git", "-C", localRepo, "show", "pulled-m1:README.md")
		if out, err := show.Output(); err != nil || strings.TrimSpace(string(out)) != "v1" {
			t.Fatalf("pulled README.md = %q (%v)", out, err)
		}
	}
}

// TestProcessWallSystemSSHSCPSFTPAndPortForward drives the real system ssh,
// scp and sftp binaries through `ssh-config` and `ssh-proxy` against a real
// bubblewrap process-wall sandbox (spec 17.7, P2.15).
func TestProcessWallSystemSSHSCPSFTPAndPortForward(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	probe := process.Driver{}.Probe(ctx)
	if !probe.OK {
		t.Skipf("process wall unavailable: %s (%s)", probe.Reason, probe.Fix)
	}
	realSSH, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not installed")
	}
	realSCP, err := exec.LookPath("scp")
	if err != nil {
		t.Skip("scp not installed")
	}
	realSFTP, err := exec.LookPath("sftp")
	if err != nil {
		t.Skip("sftp not installed")
	}
	if err := sshserve.CheckOpenSSH(ctx, realSSH); err != nil {
		t.Skipf("local ssh does not pass CVE-2023-51385 check: %v", err)
	}

	// Build both cmd/host and the root client binary BEFORE hosttest.New(t)
	// alters PATH, pinning version.Version so client and host helper match.
	binDir := t.TempDir()
	helperBin := filepath.Join(binDir, brand.HostBinary)
	clientBin := filepath.Join(binDir, brand.Name)
	ldflags := "-X github.com/iamlakshya/" + brand.Name + "/internal/version.Version=" + version.Version
	for _, target := range []struct{ out, pkg string }{
		{helperBin, "../../cmd/host"},
		{clientBin, "../.."},
	} {
		cmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-ldflags", ldflags, "-o", target.out, target.pkg)
		if out, berr := cmd.CombinedOutput(); berr != nil {
			t.Fatalf("build %s: %v\n%s", target.pkg, berr, out)
		}
	}

	th := hosttest.New(t)
	// Install helperBin where client.RemoteHelper(version.Version) looks inside th.Home.
	installedHelper := filepath.Join(th.Home, ".local", "share", brand.Name, "bin", version.Version, brand.HostBinary)
	if err := os.MkdirAll(filepath.Dir(installedHelper), 0o700); err != nil {
		t.Fatal(err)
	}
	hbBytes, err := os.ReadFile(helperBin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installedHelper, hbBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	wsHost := filepath.Join(th.Home, "m1")
	if err := os.MkdirAll(wsHost, 0o700); err != nil {
		t.Fatal(err)
	}

	// Start a loopback TCP echo server inside the sandbox when python3 exists.
	_, pyErr := exec.LookPath("python3")
	hasPy := pyErr == nil
	seedTools := append([]string(nil), imagetest.CoreTools...)
	if hasPy {
		seedTools = append(seedTools, "python3")
	}
	seededImg, _ := imagetest.SeedStore(t, paths.ImagesDir(), seedTools)
	agentScript := "sleep 90"
	if hasPy {
		agentScript = `python3 -c '
import socket, threading
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen(8)
open("/work/m1/.echo-port", "w").write(str(s.getsockname()[1]))
def serve(c):
    with c:
        while True:
            d = c.recv(4096)
            if not d:
                break
            c.sendall(d)
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
' &
sleep 90`
	}

	const id = "pwss2345"
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "m1",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", agentScript}},
		Cwd:       "/work/m1",
		Env: []string{
			"HOME=" + process.GuestHome,
			"USER=agent",
			"LOGNAME=agent",
			"LANG=C.UTF-8",
			"PATH=/usr/local/bin:/usr/bin:/bin",
			"TERM=xterm-256color",
			"HTTP_PROXY=" + process.GuestProxyURL,
			"HTTPS_PROXY=" + process.GuestProxyURL,
			"NO_PROXY=localhost,127.0.0.1,::1",
		},
		Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:    host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status: host.Status{State: host.StateStarting, Since: now},
		Image: &host.ManifestImage{
			Ref:            seededImg.Ref,
			Digest:         seededImg.Digest,
			PlatformDigest: seededImg.PlatformDigest,
			RootHash:       seededImg.RootHash,
		},
		Wall: &host.WallRecord{
			Level:          "process",
			Driver:         process.DriverName,
			Version:        probe.Version,
			Preset:         string(egress.PresetLocked),
			WorkspaceHost:  wsHost,
			WorkspaceGuest: "/work/m1",
			At:             now,
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	sb := supervisor.NewProcessSandbox(id, installedHelper, m)
	supDone := make(chan error, 1)
	go func() {
		supDone <- supervisor.RunWith(id, sb, supervisor.Options{
			HeartbeatTimeout: 10 * time.Second,
			TickInterval:     200 * time.Millisecond,
			StopGrace:        3 * time.Second,
			EgressExe:        installedHelper,
		})
	}()
	t.Cleanup(func() {
		_, _ = host.HolderRequest(id, "kill", nil, 5*time.Second)
		select {
		case <-supDone:
		case <-time.After(10 * time.Second):
		}
		_ = os.RemoveAll(paths.SessionDir(id))
	})

	hosttest.WaitFor(t, 15*time.Second, "process-wall supervisor working", func() bool {
		lm, lerr := host.LoadManifest(id)
		return lerr == nil && lm.Status.State != host.StateStarting
	})

	// Configure a separate laptop HOME for the real client binary and ssh-config.
	clientHome := t.TempDir()
	clientCfg := filepath.Join(clientHome, "cfg")
	clientState := filepath.Join(clientHome, "state")
	clientCache := filepath.Join(clientHome, "cache")
	clientRun := filepath.Join(clientHome, "run")
	for _, d := range []string{clientCfg, clientState, clientCache, clientRun} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Run real `<clientBin> ssh-config --yes` against real system ssh.
	cfgEnv := []string{
		"HOME=" + clientHome,
		"XDG_CONFIG_HOME=" + clientCfg,
		"XDG_STATE_HOME=" + clientState,
		"XDG_CACHE_HOME=" + clientCache,
		"XDG_RUNTIME_DIR=" + clientRun,
		"PATH=/usr/local/bin:/usr/bin:/bin",
	}
	sshCfgCmd := exec.CommandContext(ctx, clientBin, "ssh-config", "--yes")
	sshCfgCmd.Env = cfgEnv
	if out, cerr := sshCfgCmd.CombinedOutput(); cerr != nil {
		t.Fatalf("ssh-config --yes: %v\n%s", cerr, out)
	}

	// Write hosts.toml so `ssh-proxy m1.box.<name>` resolves host "box".
	hostsPath := filepath.Join(clientCfg, brand.Name, "hosts.toml")
	if err := os.MkdirAll(filepath.Dir(hostsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostsPath, []byte("[[host]]\nname = \"box\"\nssh = \"box\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Provide a stub `ssh` on PATH for ssh-proxy's outer transport to run the
	// local test host's helper directly in th's XDG/HOME directories.
	stubDir := filepath.Join(clientHome, "stubbin")
	if err := os.MkdirAll(stubDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stubSSH := fmt.Sprintf(`#!/bin/sh
for a; do last=$a; done
case " $* " in
*" -G "*) exit 0;;
*" -O "*) exit 1;;
*" probe.invalid "*) exit 0;;
esac
export HOME=%q
export XDG_STATE_HOME=%q
export XDG_RUNTIME_DIR=%q
export XDG_DATA_HOME=%q
export XDG_CONFIG_HOME=%q
export PATH=/usr/local/bin:/usr/bin:/bin
case "$last" in
*" bridge"*) exec %q bridge ;;
esac
exec /bin/sh -c "$last"
`, th.Home, os.Getenv("XDG_STATE_HOME"), os.Getenv("XDG_RUNTIME_DIR"), os.Getenv("XDG_DATA_HOME"), os.Getenv("XDG_CONFIG_HOME"), installedHelper)
	if err := os.WriteFile(filepath.Join(stubDir, "ssh"), []byte(stubSSH), 0o755); err != nil {
		t.Fatal(err)
	}

	userSSHCfg := filepath.Join(clientHome, ".ssh", "config")
	// OpenSSH expands ~ in UserKnownHostsFile from /etc/passwd rather than
	// $HOME, so pin the generated known_hosts path explicitly when running
	// with a temporary HOME while keeping StrictHostKeyChecking=yes from the
	// generated config.
	knownHosts := filepath.Join(clientHome, ".ssh", brand.Name, "known_hosts")
	khOpt := "UserKnownHostsFile=" + knownHosts
	target := "m1.box." + brand.Name
	toolEnv := []string{
		"HOME=" + clientHome,
		"XDG_CONFIG_HOME=" + clientCfg,
		"XDG_STATE_HOME=" + clientState,
		"XDG_CACHE_HOME=" + clientCache,
		"XDG_RUNTIME_DIR=" + clientRun,
		"PATH=" + stubDir + ":/usr/local/bin:/usr/bin:/bin",
	}

	// 1. Plain system ssh exec inside bubblewrap.
	cmd := exec.CommandContext(ctx, realSSH, "-F", userSSHCfg, "-o", khOpt, target, `printf '%s|%s\n' "$(id -u)" "$(pwd)"`)
	cmd.Env = toolEnv
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "1000|/work/m1" {
		t.Fatalf("real ssh exec = %q (%v), want 1000|/work/m1", out, err)
	}

	// 2. Real system scp into and out of /work/m1.
	laptopDir := t.TempDir()
	srcFile := filepath.Join(laptopDir, "hello.txt")
	if err := os.WriteFile(srcFile, []byte("from-real-scp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	scpUp := exec.CommandContext(ctx, realSCP, "-S", realSSH, "-F", userSSHCfg, "-o", khOpt, srcFile, target+":/work/m1/from-scp.txt")
	scpUp.Env = toolEnv
	if out, err := scpUp.CombinedOutput(); err != nil {
		t.Fatalf("real scp upload: %v\n%s", err, out)
	}
	dstFile := filepath.Join(laptopDir, "roundtrip-scp.txt")
	scpDown := exec.CommandContext(ctx, realSCP, "-S", realSSH, "-F", userSSHCfg, "-o", khOpt, target+":/work/m1/from-scp.txt", dstFile)
	scpDown.Env = toolEnv
	if out, err := scpDown.CombinedOutput(); err != nil {
		t.Fatalf("real scp download: %v\n%s", err, out)
	}
	if got, err := os.ReadFile(dstFile); err != nil || string(got) != "from-real-scp\n" {
		t.Fatalf("scp roundtrip = %q (%v)", got, err)
	}

	// 3. Real system sftp batch put/get in /work/m1.
	sftpSrc := filepath.Join(laptopDir, "sftp-in.txt")
	sftpDst := filepath.Join(laptopDir, "sftp-out.txt")
	if err := os.WriteFile(sftpSrc, []byte("from-real-sftp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sftpCmd := exec.CommandContext(ctx, realSFTP, "-S", realSSH, "-F", userSSHCfg, "-o", khOpt, "-b", "-", target)
	sftpCmd.Env = toolEnv
	sftpCmd.Stdin = strings.NewReader(fmt.Sprintf("put %s sftp-file.txt\nget sftp-file.txt %s\n", sftpSrc, sftpDst))
	if out, err := sftpCmd.CombinedOutput(); err != nil {
		t.Fatalf("real sftp batch: %v\n%s", err, out)
	}
	if got, err := os.ReadFile(sftpDst); err != nil || string(got) != "from-real-sftp\n" {
		t.Fatalf("sftp roundtrip = %q (%v)", got, err)
	}

	// 4. Disallowed ssh -R fails promptly without hanging.
	rCtx, rCancel := context.WithTimeout(ctx, 15*time.Second)
	revCmd := exec.CommandContext(rCtx, realSSH, "-F", userSSHCfg, "-o", khOpt, "-R", "0:127.0.0.1:1", "-o", "ExitOnForwardFailure=yes", target, "true")
	revCmd.Env = toolEnv
	revOut, revErr := revCmd.CombinedOutput()
	rTimedOut := rCtx.Err() != nil
	rCancel()
	if revErr == nil {
		t.Fatalf("ssh -R succeeded, want refusal:\n%s", revOut)
	}
	if rTimedOut {
		t.Fatalf("ssh -R hung until timeout:\n%s", revOut)
	}

	// 5. Disallowed ssh -A, -X and SendEnv fail/are ignored cleanly without hanging.
	axCtx, axCancel := context.WithTimeout(ctx, 15*time.Second)
	axCmd := exec.CommandContext(axCtx, realSSH, "-F", userSSHCfg, "-o", khOpt, "-A", "-X", "-o", "SendEnv=FOO", target, `printf '%s|%s|%s\n' "${SSH_AUTH_SOCK:-}" "${DISPLAY:-}" "${FOO:-}"`)
	axCmd.Env = append(append([]string(nil), toolEnv...), "FOO=secret", "SSH_AUTH_SOCK=/tmp/fake.sock", "DISPLAY=:99")
	axOut, axErr := axCmd.Output()
	axCancel()
	if axErr != nil || strings.TrimSpace(string(axOut)) != "||" {
		t.Fatalf("ssh -A -X SendEnv = %q (%v), want '||'", axOut, axErr)
	}

	// 6. Real ssh -L direct-tcpip: refused without port grant naming policy allow port,
	//    then succeeds once the port is granted.
	if hasPy {
		var guestPort int
		hosttest.WaitFor(t, 10*time.Second, "guest echo port file", func() bool {
			b, rerr := os.ReadFile(filepath.Join(wsHost, ".echo-port"))
			if rerr != nil {
				return false
			}
			p, perr := strconv.Atoi(strings.TrimSpace(string(b)))
			if perr != nil || p <= 0 {
				return false
			}
			guestPort = p
			return true
		})

		probeLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		localPort := probeLn.Addr().(*net.TCPAddr).Port
		_ = probeLn.Close()

		fwdCtx, fwdCancel := context.WithCancel(ctx)
		defer fwdCancel()
		var fwdStderr syncBuffer
		fwdCmd := exec.CommandContext(fwdCtx, realSSH, "-F", userSSHCfg, "-o", khOpt, "-N", "-o", "ExitOnForwardFailure=yes",
			"-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", localPort, guestPort), target)
		fwdCmd.Env = toolEnv
		fwdCmd.Stderr = &fwdStderr
		if err := fwdCmd.Start(); err != nil {
			t.Fatalf("start ssh -L: %v", err)
		}
		t.Cleanup(func() {
			fwdCancel()
			_ = fwdCmd.Wait()
		})

		// Wait for ssh -L listener to come up.
		hosttest.WaitFor(t, 10*time.Second, "ssh -L listener", func() bool {
			c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", localPort), 200*time.Millisecond)
			if derr != nil {
				return false
			}
			// Connection without a grant should close immediately after rejection.
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Write([]byte("denied"))
			buf := make([]byte, 16)
			n, _ := c.Read(buf)
			_ = c.Close()
			return n == 0
		})
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && !strings.Contains(fwdStderr.String(), brand.Name+" policy allow port") {
			time.Sleep(25 * time.Millisecond)
		}
		if !strings.Contains(fwdStderr.String(), brand.Name+" policy allow port") {
			t.Fatalf("ssh -L refusal stderr = %q, want %q", fwdStderr.String(), brand.Name+" policy allow port")
		}

		// Grant the port and verify ssh -L now reaches the echo server inside bubblewrap.
		if _, err := host.HolderRequest(id, "port.grant", map[string]int{"port": guestPort}, 5*time.Second); err != nil {
			t.Fatalf("port.grant: %v", err)
		}
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", localPort), 3*time.Second)
		if err != nil {
			t.Fatalf("dial granted ssh -L: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("echo-bwrap")); err != nil {
			_ = c.Close()
			t.Fatalf("write granted ssh -L: %v", err)
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		got, err := io.ReadAll(c)
		_ = c.Close()
		if err != nil || string(got) != "echo-bwrap" {
			t.Fatalf("granted ssh -L echo = %q (%v), want echo-bwrap", got, err)
		}
		_, _ = host.HolderRequest(id, "port.revoke", map[string]int{"port": guestPort}, 5*time.Second)

		// Also verify granting via `policy allow port` works for ssh -L and revokes on `policy rm`.
		if _, err := host.HolderRequest(id, api.OpPolicyAdd, api.PolicyAddArgs{
			ID:     id,
			Action: "allow",
			Door:   string(api.DoorPort),
			Target: strconv.Itoa(guestPort),
			Source: "cli",
		}, 5*time.Second); err != nil {
			t.Fatalf("policy.add allow port: %v", err)
		}
		cPol, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", localPort), 3*time.Second)
		if err != nil {
			t.Fatalf("dial policy-granted ssh -L: %v", err)
		}
		_ = cPol.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := cPol.Write([]byte("echo-policy-bwrap")); err != nil {
			_ = cPol.Close()
			t.Fatalf("write policy-granted ssh -L: %v", err)
		}
		if tc, ok := cPol.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		gotPol, err := io.ReadAll(cPol)
		_ = cPol.Close()
		if err != nil || string(gotPol) != "echo-policy-bwrap" {
			t.Fatalf("policy-granted ssh -L echo = %q (%v), want echo-policy-bwrap", gotPol, err)
		}
		if _, err := host.HolderRequest(id, api.OpPolicyRm, api.PolicyRemoveArgs{ID: id, Target: strconv.Itoa(guestPort)}, 5*time.Second); err != nil {
			t.Fatalf("policy.rm port: %v", err)
		}

		fwdCancel()
		_ = fwdCmd.Wait()
	}

	// 7. Verify audit log captured ssh_open, ssh_close, sftp_open, exec_open (and port events).
	auditBytes, err := os.ReadFile(paths.AuditLog(id))
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	wants := []string{`"event":"ssh_open"`, `"event":"ssh_close"`, `"event":"sftp_open"`, `"event":"exec_open"`}
	if hasPy {
		wants = append(wants, `"event":"port_refused"`, `"event":"port_connect"`)
	}
	for _, want := range wants {
		if !strings.Contains(string(auditBytes), want) {
			t.Errorf("audit.jsonl missing %s:\n%s", want, auditBytes)
		}
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
