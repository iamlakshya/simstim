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
