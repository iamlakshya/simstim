package gvisor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestAppArmorProfileAndFixCmd(t *testing.T) {
	runscPath := "/home/user/.local/share/" + brand.Name + "/artefacts/runtime/" + RuntimeArtifactName + "/runsc"
	prof := AppArmorProfile(runscPath)
	for _, want := range []string{"abi <abi/4.0>,", "include <tunables/global>", "profile " + AppArmorProfileName() + " " + runscPath + " flags=(unconfined)", "userns,"} {
		if !strings.Contains(prof, want) {
			t.Errorf("AppArmorProfile missing %q:\n%s", want, prof)
		}
	}
	cmd := AppArmorFixCmd(runscPath)
	if strings.Count(cmd, "sudo") != 1 || !strings.Contains(cmd, "apparmor_parser -r") || !strings.Contains(cmd, AppArmorProfilePath()) {
		t.Errorf("AppArmorFixCmd = %q, want single sudo command targeting %s", cmd, AppArmorProfilePath())
	}

	// Shell metacharacters, format specifiers, quotes and spaces in runscPath
	// must be safely quoted for AppArmor and never expanded by sh or printf.
	tricky := `/tmp/dir with spaces/$HOME/"quoted"/` + "`id`" + `/100%s/'single'/\back/runsc`
	trickyProf := AppArmorProfile(tricky)
	if !profileMatchesRunsc(trickyProf, tricky) {
		t.Fatalf("profileMatchesRunsc failed for tricky path:\n%s", trickyProf)
	}
	if !strings.Contains(trickyProf, `"/tmp/dir with spaces/$HOME/\"quoted\"/`+"`id`"+`/100%s/'single'/\\back/runsc"`) {
		t.Errorf("AppArmorProfile did not quote/escape tricky path safely:\n%s", trickyProf)
	}
	trickyCmd := AppArmorFixCmd(tricky)
	if strings.Count(trickyCmd, "sudo") != 1 {
		t.Errorf("tricky AppArmorFixCmd = %q, want single sudo", trickyCmd)
	}
	if runtime.GOOS != "windows" {
		// Execute the inner shell writer (without sudo or apparmor_parser) and
		// verify the file receives AppArmorProfile(tricky) byte for byte.
		outPath := filepath.Join(t.TempDir(), "profile")
		dry := strings.TrimPrefix(trickyCmd, "sudo ")
		dry = strings.Replace(dry, ` && apparmor_parser -r "$2"`, "", 1)
		dry = strings.Replace(dry, shellSingleQuote(AppArmorProfilePath()), shellSingleQuote(outPath), 1)
		out, err := exec.CommandContext(context.Background(), "sh", "-c", dry).CombinedOutput()
		if err != nil {
			t.Fatalf("execute AppArmorFixCmd writer: %v\n%s\ncmd=%s", err, string(out), dry)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read written profile: %v", err)
		}
		if string(got) != trickyProf {
			t.Errorf("written profile mismatch:\ngot:\n%q\nwant:\n%q", string(got), trickyProf)
		}
	}
}

func TestProbeWithScenarios(t *testing.T) {
	baseDeps := func() ProbeDeps {
		return ProbeDeps{
			GOOS:          "linux",
			GOARCH:        "amd64",
			KernelRelease: func() string { return "6.12.118+deb13-cloud-amd64" },
			ReadFile:      func(string) ([]byte, error) { return nil, os.ErrNotExist },
			Stat:          func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
			FindRunsc:     func(string) (string, error) { return "/opt/gvisor/runsc", nil },
			RunCmd: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return []byte("runsc version release-20261123.1\nspec: 1.2.1\n"), nil
			},
			SmokeRun: func(context.Context, string) error { return nil },
		}
	}

	t.Run("all OK on Debian 13", func(t *testing.T) {
		p := ProbeWith(context.Background(), baseDeps())
		if !p.OK || p.Version != "release-20261123.1" || p.Facts["platform"] != "systrap" || p.Facts["smoke_ok"] != "true" {
			t.Fatalf("probe = %+v", p)
		}
	})

	t.Run("non-Linux refused", func(t *testing.T) {
		d := baseDeps()
		d.GOOS = "darwin"
		p := ProbeWith(context.Background(), d)
		if p.OK || !strings.Contains(p.Reason, "require Linux") || p.Fix == "" {
			t.Fatalf("probe = %+v", p)
		}
	})

	t.Run("kernel older than 5.6 refused", func(t *testing.T) {
		d := baseDeps()
		d.KernelRelease = func() string { return "5.4.0-generic" }
		p := ProbeWith(context.Background(), d)
		if p.OK || !strings.Contains(p.Reason, "5.6") {
			t.Fatalf("probe = %+v", p)
		}
	})

	t.Run("missing pinned runsc gives install fix", func(t *testing.T) {
		d := baseDeps()
		d.FindRunsc = func(string) (string, error) { return "", os.ErrNotExist }
		p := ProbeWith(context.Background(), d)
		if p.OK || !strings.Contains(p.Reason, PinnedRelease) || !strings.Contains(p.Fix, "wall install gvisor") {
			t.Fatalf("probe = %+v", p)
		}
	})

	t.Run("Ubuntu AppArmor restriction without profile gives single-sudo fix", func(t *testing.T) {
		d := baseDeps()
		d.ReadFile = func(path string) ([]byte, error) {
			if path == procAppArmorUserNS {
				return []byte("1\n"), nil
			}
			return nil, os.ErrNotExist
		}
		d.SmokeRun = func(context.Context, string) error {
			return errors.New("fork/exec gvisor-sentry-prewarmer: operation not permitted")
		}
		p := ProbeWith(context.Background(), d)
		if p.OK || !strings.Contains(p.Reason, "AppArmor") || strings.Count(p.Fix, "sudo") != 1 || !strings.Contains(p.Fix, AppArmorProfilePath()) {
			t.Fatalf("probe = %+v", p)
		}
		if p.Facts["runsc_apparmor"] != "blocked" {
			t.Errorf("facts = %+v", p.Facts)
		}
	})

	t.Run("Ubuntu AppArmor restriction with matching profile reloads it", func(t *testing.T) {
		d := baseDeps()
		d.ReadFile = func(path string) ([]byte, error) {
			switch path {
			case procAppArmorUserNS:
				return []byte("1\n"), nil
			case AppArmorProfilePath():
				return []byte(AppArmorProfile("/opt/gvisor/runsc")), nil
			default:
				return nil, os.ErrNotExist
			}
		}
		d.SmokeRun = func(context.Context, string) error {
			return errors.New("operation not permitted")
		}
		p := ProbeWith(context.Background(), d)
		want := "sudo apparmor_parser -r " + AppArmorProfilePath()
		if p.OK || p.Fix != want {
			t.Fatalf("probe.Fix = %q, want %q (probe=%+v)", p.Fix, want, p)
		}
		if p.Facts["runsc_apparmor_profile"] != "installed" {
			t.Errorf("facts = %+v", p.Facts)
		}
	})

	t.Run("Ubuntu AppArmor restriction with stale profile rewrites it", func(t *testing.T) {
		d := baseDeps()
		d.ReadFile = func(path string) ([]byte, error) {
			switch path {
			case procAppArmorUserNS:
				return []byte("1\n"), nil
			case AppArmorProfilePath():
				return []byte(AppArmorProfile("/opt/gvisor-old/runsc")), nil
			default:
				return nil, os.ErrNotExist
			}
		}
		d.SmokeRun = func(context.Context, string) error {
			return errors.New("operation not permitted")
		}
		p := ProbeWith(context.Background(), d)
		want := AppArmorFixCmd("/opt/gvisor/runsc")
		if p.OK || p.Fix != want {
			t.Fatalf("probe.Fix = %q, want %q (probe=%+v)", p.Fix, want, p)
		}
		if p.Facts["runsc_apparmor_profile"] != "stale" {
			t.Errorf("facts = %+v", p.Facts)
		}
	})

	t.Run("max_user_namespaces=0 gives sysctl fix", func(t *testing.T) {
		d := baseDeps()
		d.ReadFile = func(path string) ([]byte, error) {
			if path == procMaxUserNS {
				return []byte("0\n"), nil
			}
			return nil, os.ErrNotExist
		}
		d.SmokeRun = func(context.Context, string) error { return errors.New("ENOSPC") }
		p := ProbeWith(context.Background(), d)
		if p.OK || !strings.Contains(p.Reason, "max_user_namespaces") || !strings.Contains(p.Fix, "sysctl -p") {
			t.Fatalf("probe = %+v", p)
		}
	})
}
