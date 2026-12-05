//go:build linux

package process

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/image/imagetest"
)

// TestProcessWallMirroredPathsOnSealedRootfs executes real bubblewrap against a
// sealed 0555 session rootfs with both macOS-style (/Users/me + /Users/me/src/app)
// and Linux-style (/home/dev + /home/dev/src/app) mirrored paths, proving
// that /, /Users and /home stay read-only while HOME and the nested workspace
// stay writable under real mount isolation + Landlock.
func TestProcessWallMirroredPathsOnSealedRootfs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	probe := Driver{}.Probe(ctx)
	if !probe.OK {
		t.Skipf("process wall unavailable on this host: %s (%s)", probe.Reason, probe.Fix)
	}
	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	rootfs := imagetest.BuildRootfs(t, []string{"sh"}, testBin)

	for _, tc := range []struct {
		name     string
		home     string
		ws       string
		roParent string
	}{
		{"macos_users", "/Users/me", "/Users/me/src/app", "/Users"},
		{"linux_home", "/home/dev", "/home/dev/src/app", "/home"},
		{"var_tmp_home", "/var/tmp/bench/laptop-home", "/var/tmp/bench/laptop-home/plain", "/"},
		{"silverblue_var_home", "/var/home/dev", "/var/home/dev/src/app", "/var"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			ws := filepath.Join(tmp, "ws")
			stateDir := filepath.Join(tmp, "state")
			if err := os.MkdirAll(ws, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(stateDir, ".claude", "projects"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ws, "seed.txt"), []byte("hello-mirror\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			plan, err := BuildPlan(Spec{
				SessionID:      "m-" + tc.name,
				HelperExe:      testBin,
				Rootfs:         rootfs,
				WorkspaceHost:  ws,
				WorkspaceGuest: tc.ws,
				GuestHome:      tc.home,
				StateHost:      stateDir,
				StateDirs:      []string{".claude/projects"},
				ExtraEnv: []string{
					"PROCESS_WALL_MIRROR_HELPER=1",
					"MIRROR_WANT_HOME=" + tc.home,
					"MIRROR_WANT_WS=" + tc.ws,
					"MIRROR_RO_PARENT=" + tc.roParent,
				},
				DisableUserNS: supportsDisableUserNS(ctx, ""),
			})
			if err != nil {
				t.Fatalf("BuildPlan: %v", err)
			}

			idx := len(plan.Args) - 3
			args := append([]string(nil), plan.Args[:idx+1]...)
			args = append(args, plan.GuestHelper, "-test.run=^TestProcessWallMirrorInnerHelper$", "-test.v")

			secBytes, err := SeccompBPF()
			if err != nil {
				t.Fatalf("SeccompBPF: %v", err)
			}
			dummy, err := memFile("dummy-link", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer dummy.Close()
			secFile, err := memFile("seccomp", secBytes)
			if err != nil {
				t.Fatal(err)
			}
			defer secFile.Close()
			extraFiles := []*os.File{dummy, secFile}
			for _, bd := range plan.BindData {
				f, ferr := memFile(bd.Name, bd.Data)
				if ferr != nil {
					t.Fatal(ferr)
				}
				defer f.Close()
				extraFiles = append(extraFiles, f)
			}

			cmd := exec.CommandContext(ctx, plan.BwrapPath, args...)
			cmd.ExtraFiles = extraFiles
			out, err := cmd.CombinedOutput()
			t.Logf("mirror inner output (%s):\n%s", tc.name, string(out))
			if err != nil {
				t.Fatalf("mirrored bwrap run (%s) failed: %v", tc.name, err)
			}
			got, err := os.ReadFile(filepath.Join(ws, "written.txt"))
			if err != nil || string(got) != "from-sandbox\n" {
				t.Fatalf("host workspace written.txt = (%q, %v)", got, err)
			}
		})
	}
}

func TestProcessWallMirrorInnerHelper(t *testing.T) {
	if os.Getenv("PROCESS_WALL_MIRROR_HELPER") != "1" {
		t.Skip("helper runs inside TestProcessWallMirroredPathsOnSealedRootfs")
	}
	cfg, ok, err := LandlockFromEnv()
	if !ok || err != nil {
		t.Fatalf("LandlockFromEnv ok=%v err=%v", ok, err)
	}
	_ = os.Unsetenv(LandlockEnvVar())
	if err := ApplyLandlock(cfg); err != nil {
		t.Fatalf("ApplyLandlock: %v", err)
	}

	wantHome := os.Getenv("MIRROR_WANT_HOME")
	wantWS := os.Getenv("MIRROR_WANT_WS")
	roParent := os.Getenv("MIRROR_RO_PARENT")

	if got := os.Getenv("HOME"); got != wantHome {
		t.Fatalf("HOME = %q, want %q", got, wantHome)
	}
	wd, err := os.Getwd()
	if err != nil || wd != wantWS {
		t.Fatalf("getwd = (%q, %v), want %q", wd, err, wantWS)
	}
	seed, err := os.ReadFile(filepath.Join(wantWS, "seed.txt"))
	if err != nil || string(seed) != "hello-mirror\n" {
		t.Fatalf("seed.txt = (%q, %v)", seed, err)
	}
	if err := os.WriteFile(filepath.Join(wantWS, "written.txt"), []byte("from-sandbox\n"), 0o600); err != nil {
		t.Fatalf("write workspace: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wantHome, ".mirror-ok"), []byte("ok\n"), 0o600); err != nil {
		t.Fatalf("write home: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wantHome, ".claude", "projects", "p.txt"), []byte("ok\n"), 0o600); err != nil {
		t.Fatalf("write state dir under home: %v", err)
	}
	for _, denied := range []string{"/root-denied", filepath.Join(roParent, "parent-denied")} {
		if err := os.WriteFile(denied, []byte("no"), 0o600); err == nil {
			_ = os.Remove(denied)
			t.Fatalf("write to %s unexpectedly succeeded", denied)
		}
	}
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil || !strings.Contains(string(passwd), ":"+wantHome+":") {
		t.Fatalf("/etc/passwd = (%q, %v), want %q", passwd, err, wantHome)
	}
}

// TestProcessWallGuestGitSeedUnderLandlockAndSeccomp executes real bubblewrap
// with a sealed 0555 rootfs containing git, Landlock and seccomp-bpf, mounts
// SeedStageHost read-only at <GuestRunDir>/seed-stage, and extracts a git
// bundle + binary patch + untracked file inside the wall as uid 1000.
func TestProcessWallGuestGitSeedUnderLandlockAndSeccomp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed to build test rootfs and fixture bundle")
	}
	probe := Driver{}.Probe(ctx)
	if !probe.OK {
		t.Skipf("process wall unavailable on this host: %s (%s)", probe.Reason, probe.Fix)
	}
	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	rootfs := imagetest.BuildRootfs(t, []string{"sh", "git"}, testBin)

	tmp := t.TempDir()
	srcRepo := filepath.Join(tmp, "src")
	wsHost := filepath.Join(tmp, "ws")
	seedStage := filepath.Join(tmp, "seed-stage")
	for _, d := range []string{srcRepo, wsHost, seedStage} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	runGit := func(dir string, args ...string) string {
		c := exec.CommandContext(ctx, "git", args...)
		c.Dir = dir
		c.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=Tester", "GIT_COMMITTER_EMAIL=t@example.com",
		)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit(srcRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(srcRepo, "a.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(srcRepo, "add", "a.txt")
	runGit(srcRepo, "commit", "-m", "initial")
	wantHead := runGit(srcRepo, "rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(srcRepo, "a.txt"), []byte("v2 dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(srcRepo, "bundle", "create", filepath.Join(seedStage, "0.bundle"), "refs/heads/main")
	diffCmd := exec.CommandContext(ctx, "git", "-c", "diff.mnemonicPrefix=false", "-c", "diff.noprefix=false", "diff", "--binary", "HEAD")
	diffCmd.Dir = srcRepo
	patchBytes, err := diffCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedStage, "0.patch"), patchBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	plan, err := BuildPlan(Spec{
		SessionID:      "m-seed01",
		HelperExe:      testBin,
		Rootfs:         rootfs,
		WorkspaceHost:  wsHost,
		WorkspaceGuest: "/Users/me/src/app",
		GuestHome:      "/Users/me",
		SeedStageHost:  seedStage,
		ExtraEnv: []string{
			"PROCESS_WALL_SEED_HELPER=1",
			"SEED_WANT_WS=/Users/me/src/app",
			"SEED_WANT_HEAD=" + wantHead,
			"SEED_STAGE_GUEST=" + GuestRunDir() + "/seed-stage",
		},
		DisableUserNS: supportsDisableUserNS(ctx, ""),
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}

	idx := len(plan.Args) - 3
	args := append([]string(nil), plan.Args[:idx+1]...)
	args = append(args, plan.GuestHelper, "-test.run=^TestProcessWallSeedInnerHelper$", "-test.v")

	secBytes, err := SeccompBPF()
	if err != nil {
		t.Fatalf("SeccompBPF: %v", err)
	}
	dummy, err := memFile("dummy-link", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dummy.Close()
	secFile, err := memFile("seccomp", secBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer secFile.Close()
	extraFiles := []*os.File{dummy, secFile}
	for _, bd := range plan.BindData {
		f, ferr := memFile(bd.Name, bd.Data)
		if ferr != nil {
			t.Fatal(ferr)
		}
		defer f.Close()
		extraFiles = append(extraFiles, f)
	}

	cmd := exec.CommandContext(ctx, plan.BwrapPath, args...)
	cmd.ExtraFiles = extraFiles
	out, err := cmd.CombinedOutput()
	t.Logf("seed inner output:\n%s", string(out))
	if err != nil {
		t.Fatalf("bwrap guest git seed failed: %v", err)
	}
	if gotHead := runGit(wsHost, "rev-parse", "HEAD"); gotHead != wantHead {
		t.Fatalf("host ws HEAD = %s, want %s", gotHead, wantHead)
	}
	if gotA, err := os.ReadFile(filepath.Join(wsHost, "a.txt")); err != nil || string(gotA) != "v2 dirty\n" {
		t.Fatalf("host ws a.txt = (%q, %v)", gotA, err)
	}
}

func TestProcessWallSeedInnerHelper(t *testing.T) {
	if os.Getenv("PROCESS_WALL_SEED_HELPER") != "1" {
		t.Skip("helper runs inside TestProcessWallGuestGitSeedUnderLandlockAndSeccomp")
	}
	cfg, ok, err := LandlockFromEnv()
	if !ok || err != nil {
		t.Fatalf("LandlockFromEnv ok=%v err=%v", ok, err)
	}
	_ = os.Unsetenv(LandlockEnvVar())
	if err := ApplyLandlock(cfg); err != nil {
		t.Fatalf("ApplyLandlock: %v", err)
	}

	ws := os.Getenv("SEED_WANT_WS")
	stage := os.Getenv("SEED_STAGE_GUEST")
	wantHead := os.Getenv("SEED_WANT_HEAD")

	// Seed stage must be read-only inside the wall.
	if err := os.WriteFile(filepath.Join(stage, "tamper"), []byte("no"), 0o600); err == nil {
		t.Fatal("seed-stage mount unexpectedly writable inside wall")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runGit := func(args ...string) string {
		full := append([]string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "safe.directory=*"}, args...)
		c := exec.CommandContext(ctx, "/usr/bin/git", full...)
		c.Dir = ws
		c.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/tmp", "LANG=C.UTF-8"}
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("guest git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "--quiet")
	runGit("fetch", "--quiet", "--", filepath.Join(stage, "0.bundle"), "refs/heads/main")
	runGit("checkout", "--quiet", "-f", "-B", "main", "FETCH_HEAD")
	runGit("apply", "--whitespace=nowarn", "--", filepath.Join(stage, "0.patch"))
	if got := runGit("rev-parse", "HEAD"); got != wantHead {
		t.Fatalf("guest HEAD = %s, want %s", got, wantHead)
	}
}
