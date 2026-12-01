package process

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

type fakeFileInfo struct{}

func (fakeFileInfo) Name() string       { return "f" }
func (fakeFileInfo) Size() int64        { return 0 }
func (fakeFileInfo) Mode() os.FileMode  { return 0o644 }
func (fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (fakeFileInfo) IsDir() bool        { return false }
func (fakeFileInfo) Sys() any           { return nil }

func baseDeps(files map[string]string, bins map[string]string, run func(name string, args []string) ([]byte, error)) ProbeDeps {
	return ProbeDeps{
		GOOS:          "linux",
		KernelRelease: func() string { return "6.12.118+deb13-cloud-amd64" },
		ReadFile: func(p string) ([]byte, error) {
			v, ok := files[p]
			if !ok {
				return nil, os.ErrNotExist
			}
			return []byte(v), nil
		},
		Stat: func(p string) (os.FileInfo, error) {
			if _, ok := files[p]; ok {
				return fakeFileInfo{}, nil
			}
			return nil, os.ErrNotExist
		},
		LookPath: func(name string) (string, error) {
			if p, ok := bins[name]; ok {
				return p, nil
			}
			return "", errors.New("not found")
		},
		LandlockABI: func() int { return 6 },
		SeccompOK:   func() bool { return true },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			return run(name, args)
		},
	}
}

func TestProbeWithScenarios(t *testing.T) {
	ctx := context.Background()

	t.Run("debian 13 with working bwrap", func(t *testing.T) {
		d := baseDeps(
			map[string]string{
				etcOSRelease:  "ID=debian\nVERSION_ID=\"13\"\n",
				procMaxUserNS: "15588\n",
			},
			map[string]string{"bwrap": "/usr/bin/bwrap", "true": "/usr/bin/true"},
			func(name string, args []string) ([]byte, error) {
				if name == "/usr/bin/bwrap" && len(args) == 1 && args[0] == "--version" {
					return []byte("bubblewrap 0.11.0\n"), nil
				}
				return nil, nil
			},
		)
		p := ProbeWith(ctx, d)
		if !p.OK || p.Level != wall.Process || p.Version != "0.11.0" {
			t.Fatalf("probe = %+v, want OK with version 0.11.0", p)
		}
		if p.Facts["userns"] != "true" || p.Facts["landlock_abi"] != "6" || p.Facts["seccomp"] != "true" {
			t.Errorf("facts = %+v", p.Facts)
		}
	})

	t.Run("debian 13 without bwrap", func(t *testing.T) {
		d := baseDeps(
			map[string]string{
				etcOSRelease:  "ID=debian\nVERSION_ID=\"13\"\n",
				procMaxUserNS: "15588\n",
			},
			map[string]string{"unshare": "/usr/bin/unshare"},
			func(string, []string) ([]byte, error) { return nil, nil },
		)
		p := ProbeWith(ctx, d)
		if p.OK {
			t.Fatalf("probe OK without bwrap: %+v", p)
		}
		wantFix := "sudo sh -c 'apt-get update && apt-get install -y bubblewrap'"
		if !strings.Contains(p.Reason, "bubblewrap") || p.Fix != wantFix {
			t.Errorf("reason=%q fix=%q, want %q", p.Reason, p.Fix, wantFix)
		}
		if strings.Count(p.Fix, "sudo") != 1 {
			t.Errorf("expected single sudo command, got %q", p.Fix)
		}
		if p.Facts["userns"] != "true" {
			t.Errorf("expected direct userns check to pass: %+v", p.Facts)
		}
	})

	t.Run("ubuntu 24.04 apparmor blocks bwrap without profile", func(t *testing.T) {
		d := baseDeps(
			map[string]string{
				etcOSRelease:       "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
				procMaxUserNS:      "31176\n",
				procAppArmorUserNS: "1\n",
			},
			map[string]string{"bwrap": "/usr/bin/bwrap", "true": "/usr/bin/true"},
			func(_ string, args []string) ([]byte, error) {
				if len(args) == 1 && args[0] == "--version" {
					return []byte("bubblewrap 0.9.0\n"), nil
				}
				return []byte("bwrap: setting up uid map: Permission denied\n"), errors.New("exit status 1")
			},
		)
		p := ProbeWith(ctx, d)
		if p.OK {
			t.Fatalf("probe should fail under Ubuntu AppArmor without profile: %+v", p)
		}
		if p.Facts["apparmor_userns"] != "true" || p.Facts["bwrap_apparmor"] != "blocked" {
			t.Errorf("facts = %+v", p.Facts)
		}
		wantFix := "sudo sh -c 'apt-get update && apt-get install -y apparmor-profiles apparmor-utils && install -m 0644 /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/bwrap-userns-restrict && apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict'"
		if !strings.Contains(p.Reason, "AppArmor") || p.Fix != wantFix {
			t.Errorf("reason=%q fix=%q, want %q", p.Reason, p.Fix, wantFix)
		}
		if strings.Count(p.Fix, "sudo") != 1 {
			t.Errorf("expected single sudo command, got %q", p.Fix)
		}
	})

	t.Run("ubuntu 24.04 plain bwrap profile on disk points apparmor_parser to it", func(t *testing.T) {
		d := baseDeps(
			map[string]string{
				etcOSRelease:       "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
				procMaxUserNS:      "31176\n",
				procAppArmorUserNS: "1\n",
				appArmorBwrapPlain: "profile bwrap ...",
			},
			map[string]string{"bwrap": "/usr/bin/bwrap", "true": "/usr/bin/true"},
			func(_ string, args []string) ([]byte, error) {
				if len(args) == 1 && args[0] == "--version" {
					return []byte("bubblewrap 0.9.0\n"), nil
				}
				return []byte("bwrap: setting up uid map: Permission denied\n"), errors.New("exit status 1")
			},
		)
		p := ProbeWith(ctx, d)
		wantFix := "sudo apparmor_parser -r " + appArmorBwrapPlain
		if p.OK || p.Fix != wantFix {
			t.Errorf("probe = %+v, want Fix=%q", p, wantFix)
		}
	})

	t.Run("ubuntu 24.04 extra profile present on disk", func(t *testing.T) {
		d := baseDeps(
			map[string]string{
				etcOSRelease:       "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
				procMaxUserNS:      "31176\n",
				procAppArmorUserNS: "1\n",
				appArmorBwrapExtra: "profile bwrap ...",
			},
			map[string]string{"bwrap": "/usr/bin/bwrap", "true": "/usr/bin/true"},
			func(_ string, args []string) ([]byte, error) {
				if len(args) == 1 && args[0] == "--version" {
					return []byte("bubblewrap 0.9.0\n"), nil
				}
				return []byte("bwrap: Creating new namespace failed: Permission denied\n"), errors.New("exit status 1")
			},
		)
		p := ProbeWith(ctx, d)
		wantFix := "sudo sh -c 'install -m 0644 /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/bwrap-userns-restrict && apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict'"
		if p.OK || p.Fix != wantFix || strings.Count(p.Fix, "sudo") != 1 {
			t.Errorf("probe = %+v, want Fix=%q", p, wantFix)
		}
	})

	t.Run("ubuntu 24.04 missing bwrap suggests bubblewrap and apparmor-profiles in one sudo", func(t *testing.T) {
		d := baseDeps(
			map[string]string{
				etcOSRelease:       "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
				procMaxUserNS:      "31176\n",
				procAppArmorUserNS: "1\n",
			},
			map[string]string{"unshare": "/usr/bin/unshare"},
			func(string, []string) ([]byte, error) { return nil, errors.New("EPERM") },
		)
		p := ProbeWith(ctx, d)
		wantFix := "sudo sh -c 'apt-get update && apt-get install -y bubblewrap apparmor-profiles apparmor-utils && install -m 0644 /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/bwrap-userns-restrict && apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict'"
		if p.OK || p.Fix != wantFix || strings.Count(p.Fix, "sudo") != 1 {
			t.Errorf("probe = %+v, want Fix=%q", p, wantFix)
		}
	})

	t.Run("ubuntu 24.04 missing bwrap with extra profile already on disk", func(t *testing.T) {
		d := baseDeps(
			map[string]string{
				etcOSRelease:       "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
				procMaxUserNS:      "31176\n",
				procAppArmorUserNS: "1\n",
				appArmorBwrapExtra: "profile bwrap ...",
			},
			map[string]string{"unshare": "/usr/bin/unshare"},
			func(string, []string) ([]byte, error) { return nil, errors.New("EPERM") },
		)
		p := ProbeWith(ctx, d)
		wantFix := "sudo sh -c 'apt-get update && apt-get install -y bubblewrap && install -m 0644 /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/bwrap-userns-restrict && apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict'"
		if p.OK || p.Fix != wantFix || strings.Count(p.Fix, "sudo") != 1 {
			t.Errorf("probe = %+v, want Fix=%q", p, wantFix)
		}
	})

	t.Run("ubuntu 24.10 restricted missing bwrap without profile gets profile install too", func(t *testing.T) {
		d := baseDeps(
			map[string]string{
				etcOSRelease:       "ID=ubuntu\nVERSION_ID=\"24.10\"\n",
				procMaxUserNS:      "31176\n",
				procAppArmorUserNS: "1\n",
			},
			nil,
			func(string, []string) ([]byte, error) { return nil, errors.New("EPERM") },
		)
		p := ProbeWith(ctx, d)
		if p.OK || !strings.Contains(p.Fix, "bwrap-userns-restrict") || strings.Count(p.Fix, "sudo") != 1 {
			t.Errorf("probe = %+v", p)
		}
	})

	t.Run("ubuntu 25.04 missing bwrap with profile installed only installs bubblewrap", func(t *testing.T) {
		d := baseDeps(
			map[string]string{
				etcOSRelease:          "ID=ubuntu\nVERSION_ID=\"25.04\"\n",
				procMaxUserNS:         "31176\n",
				procAppArmorUserNS:    "1\n",
				appArmorBwrapRestrict: "profile bwrap ...",
			},
			nil,
			func(string, []string) ([]byte, error) { return nil, errors.New("EPERM") },
		)
		p := ProbeWith(ctx, d)
		wantFix := "sudo sh -c 'apt-get update && apt-get install -y bubblewrap'"
		if p.OK || p.Fix != wantFix || strings.Count(p.Fix, "sudo") != 1 {
			t.Errorf("probe = %+v, want Fix=%q", p, wantFix)
		}
	})

	t.Run("custom bwrap outside /usr/bin/bwrap under AppArmor", func(t *testing.T) {
		d := baseDeps(
			map[string]string{
				etcOSRelease:       "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
				procMaxUserNS:      "31176\n",
				procAppArmorUserNS: "1\n",
			},
			map[string]string{"bwrap": "/usr/local/bin/bwrap", "true": "/usr/bin/true"},
			func(_ string, args []string) ([]byte, error) {
				if len(args) == 1 && args[0] == "--version" {
					return []byte("bubblewrap 0.11.0\n"), nil
				}
				return []byte("bwrap: setting up uid map: Permission denied\n"), errors.New("exit status 1")
			},
		)
		p := ProbeWith(ctx, d)
		wantFix := "sudo sh -c 'apt-get update && apt-get install -y bubblewrap apparmor-profiles apparmor-utils && install -m 0644 /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/bwrap-userns-restrict && apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict'"
		if p.OK || !strings.Contains(p.Reason, "/usr/local/bin/bwrap") || p.Fix != wantFix || strings.Count(p.Fix, "sudo") != 1 {
			t.Errorf("probe = %+v, want Fix=%q", p, wantFix)
		}
	})

	t.Run("custom bwrap outside /usr/bin/bwrap when system bwrap and profile exist", func(t *testing.T) {
		d := baseDeps(
			map[string]string{
				etcOSRelease:          "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
				procMaxUserNS:         "31176\n",
				procAppArmorUserNS:    "1\n",
				appArmorBwrapRestrict: "profile bwrap ...",
				systemBwrapPath:       "bin",
			},
			map[string]string{"bwrap": "/usr/local/bin/bwrap", "true": "/usr/bin/true"},
			func(_ string, args []string) ([]byte, error) {
				if len(args) == 1 && args[0] == "--version" {
					return []byte("bubblewrap 0.11.0\n"), nil
				}
				return []byte("bwrap: setting up uid map: Permission denied\n"), errors.New("exit status 1")
			},
		)
		p := ProbeWith(ctx, d)
		wantFix := "sudo apparmor_parser -r " + appArmorBwrapRestrict
		if p.OK || p.Facts["bwrap"] != systemBwrapPath || p.Fix != wantFix || strings.Count(p.Fix, "sudo") != 1 {
			t.Errorf("probe = %+v, want Facts[bwrap]=%q and Fix=%q", p, systemBwrapPath, wantFix)
		}
	})

	t.Run("ubuntu 25.04 with loaded bwrap-userns-restrict succeeds", func(t *testing.T) {
		d := baseDeps(
			map[string]string{
				etcOSRelease:           "ID=ubuntu\nVERSION_ID=\"25.04\"\n",
				procMaxUserNS:          "31176\n",
				procAppArmorUserNS:     "1\n",
				procAppArmorUnconfined: "1\n",
				appArmorBwrapRestrict:  "profile bwrap ...",
			},
			map[string]string{"bwrap": "/usr/bin/bwrap", "true": "/usr/bin/true"},
			func(_ string, args []string) ([]byte, error) {
				if len(args) == 1 && args[0] == "--version" {
					return []byte("bubblewrap 0.11.0\n"), nil
				}
				return nil, nil
			},
		)
		p := ProbeWith(ctx, d)
		if !p.OK || p.Facts["apparmor_userns"] != "true" || p.Facts["bwrap_apparmor"] != "allowed" {
			t.Fatalf("probe = %+v", p)
		}
	})

	t.Run("old kernel rejected", func(t *testing.T) {
		d := baseDeps(nil, nil, func(string, []string) ([]byte, error) { return nil, nil })
		d.KernelRelease = func() string { return "5.10.0-28-amd64" }
		p := ProbeWith(ctx, d)
		if p.OK || !strings.Contains(p.Reason, "5.13") {
			t.Errorf("probe = %+v", p)
		}
	})

	t.Run("no landlock rejected", func(t *testing.T) {
		d := baseDeps(nil, map[string]string{"bwrap": "/usr/bin/bwrap"}, func(string, []string) ([]byte, error) { return nil, nil })
		d.LandlockABI = func() int { return 0 }
		p := ProbeWith(ctx, d)
		if p.OK || !strings.Contains(p.Reason, "Landlock") {
			t.Errorf("probe = %+v", p)
		}
	})

	t.Run("no seccomp rejected", func(t *testing.T) {
		d := baseDeps(nil, map[string]string{"bwrap": "/usr/bin/bwrap"}, func(string, []string) ([]byte, error) { return nil, nil })
		d.SeccompOK = func() bool { return false }
		p := ProbeWith(ctx, d)
		if p.OK || !strings.Contains(p.Reason, "seccomp") {
			t.Errorf("probe = %+v", p)
		}
	})

	t.Run("max_user_namespaces zero", func(t *testing.T) {
		d := baseDeps(
			map[string]string{procMaxUserNS: "0\n"},
			map[string]string{"bwrap": "/usr/bin/bwrap"},
			func(string, []string) ([]byte, error) { return nil, errors.New("EPERM") },
		)
		p := ProbeWith(ctx, d)
		conf := "/etc/sysctl.d/50-" + brand.Name + "-userns-max.conf"
		wantFix := "sudo sh -c 'printf \"user.max_user_namespaces = 15000\\n\" > " + conf + " && sysctl -p " + conf + "'"
		if p.OK || !strings.Contains(p.Reason, "max_user_namespaces") || p.Fix != wantFix || strings.Count(p.Fix, "sudo") != 1 {
			t.Errorf("probe = %+v, want Fix=%q", p, wantFix)
		}
	})

	t.Run("unprivileged_userns_clone zero", func(t *testing.T) {
		d := baseDeps(
			map[string]string{procUnprivUserNSClone: "0\n"},
			map[string]string{"bwrap": "/usr/bin/bwrap"},
			func(string, []string) ([]byte, error) { return nil, errors.New("EPERM") },
		)
		p := ProbeWith(ctx, d)
		conf := "/etc/sysctl.d/50-" + brand.Name + "-userns-clone.conf"
		wantFix := "sudo sh -c 'printf \"kernel.unprivileged_userns_clone = 1\\n\" > " + conf + " && sysctl -p " + conf + "'"
		if p.OK || !strings.Contains(p.Reason, "unprivileged_userns_clone") || p.Fix != wantFix || strings.Count(p.Fix, "sudo") != 1 {
			t.Errorf("probe = %+v, want Fix=%q", p, wantFix)
		}
	})

	t.Run("passing bwrap smoke test decides over sysctl values", func(t *testing.T) {
		for name, files := range map[string]map[string]string{
			"max_user_namespaces=0":       {procMaxUserNS: "0\n"},
			"unprivileged_userns_clone=0": {procUnprivUserNSClone: "0\n"},
		} {
			t.Run(name, func(t *testing.T) {
				d := baseDeps(
					files,
					map[string]string{"bwrap": "/usr/bin/bwrap", "true": "/usr/bin/true"},
					func(_ string, args []string) ([]byte, error) {
						if len(args) == 1 && args[0] == "--version" {
							return []byte("bubblewrap 0.11.0\n"), nil
						}
						return nil, nil
					},
				)
				p := ProbeWith(ctx, d)
				if !p.OK || p.Facts["userns"] != "true" {
					t.Errorf("probe = %+v, want OK=true and facts[userns]=true", p)
				}
			})
		}
	})

	t.Run("docker container refuses unshare", func(t *testing.T) {
		d := baseDeps(
			map[string]string{etcOSRelease: "ID=debian\n", procMaxUserNS: "15588\n"},
			map[string]string{"bwrap": "/usr/bin/bwrap", "true": "/usr/bin/true"},
			func(_ string, args []string) ([]byte, error) {
				if len(args) == 1 && args[0] == "--version" {
					return []byte("bubblewrap 0.11.0\n"), nil
				}
				return []byte("bwrap: Creating new namespace failed: Operation not permitted\n"), errors.New("exit status 1")
			},
		)
		p := ProbeWith(ctx, d)
		if p.OK || !strings.Contains(p.Reason, "Operation not permitted") {
			t.Errorf("probe = %+v", p)
		}
	})

	t.Run("distro package hints", func(t *testing.T) {
		for id, want := range map[string]string{
			"fedora":   "sudo dnf install bubblewrap",
			"arch":     "sudo pacman -S bubblewrap",
			"alpine":   "sudo apk add bubblewrap",
			"opensuse": "sudo zypper install bubblewrap",
			"nixos":    "install the bubblewrap package",
		} {
			d := baseDeps(map[string]string{etcOSRelease: "ID=" + id + "\n"}, nil, func(string, []string) ([]byte, error) { return nil, errors.New("no") })
			p := ProbeWith(ctx, d)
			if p.Fix != want {
				t.Errorf("distro %s: fix = %q, want %q", id, p.Fix, want)
			}
		}
	})

	t.Run("package manager lookpath fallback without os-release", func(t *testing.T) {
		d := baseDeps(nil, map[string]string{"apt-get": "/usr/bin/apt-get"}, func(string, []string) ([]byte, error) { return nil, errors.New("no") })
		p := ProbeWith(ctx, d)
		want := "sudo sh -c 'apt-get update && apt-get install -y bubblewrap'"
		if p.Fix != want || strings.Count(p.Fix, "sudo") != 1 {
			t.Errorf("fallback fix = %q, want %q", p.Fix, want)
		}
	})

	t.Run("non-linux host", func(t *testing.T) {
		d := baseDeps(nil, nil, nil)
		d.GOOS = "darwin"
		p := ProbeWith(ctx, d)
		if p.OK || !strings.Contains(p.Reason, "Linux") {
			t.Errorf("probe = %+v", p)
		}
	})
}

func TestLiveProcessProbe(t *testing.T) {
	p := Driver{}.Probe(context.Background())
	if p.Driver != DriverName || p.Level != wall.Process {
		t.Fatalf("probe header = %+v", p)
	}
	if runtime.GOOS == "linux" {
		if p.Facts["kernel"] == "" {
			t.Errorf("missing kernel fact: %+v", p.Facts)
		}
		if p.Facts["seccomp"] != "true" {
			t.Errorf("expected seccomp on Linux test runner: %+v", p.Facts)
		}
	}
}

func TestCustomBwrapPrefersSystemBinaryUnderAppArmor(t *testing.T) {
	d := ProbeDeps{
		GOOS:          "linux",
		KernelRelease: func() string { return "6.8.0-45-generic" },
		LandlockABI:   func() int { return 4 },
		SeccompOK:     func() bool { return true },
		ReadFile: func(p string) ([]byte, error) {
			switch p {
			case etcOSRelease:
				return []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\n"), nil
			case procMaxUserNS:
				return []byte("31176\n"), nil
			case procAppArmorUserNS:
				return []byte("1\n"), nil
			default:
				return nil, os.ErrNotExist
			}
		},
		Stat: func(p string) (os.FileInfo, error) {
			if p == appArmorBwrapRestrict || p == systemBwrapPath {
				return fakeFileInfo{}, nil
			}
			return nil, os.ErrNotExist
		},
		LookPath: func(name string) (string, error) {
			if name == "bwrap" {
				return "/usr/local/bin/bwrap", nil
			}
			if name == "true" {
				return "/usr/bin/true", nil
			}
			return "", errors.New("not found")
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if len(args) == 1 && args[0] == "--version" {
				return []byte("bubblewrap 0.11.0\n"), nil
			}
			if name == systemBwrapPath {
				return nil, nil
			}
			return []byte("bwrap: setting up uid map: Permission denied\n"), errors.New("exit status 1")
		},
	}
	p := ProbeWith(context.Background(), d)
	if !p.OK || p.Facts["bwrap"] != systemBwrapPath {
		t.Fatalf("ProbeWith with working %s = %+v, want OK=true using %s", systemBwrapPath, p, systemBwrapPath)
	}
}

func TestUserNSSysctlFixesDoNotClobberEachOther(t *testing.T) {
	f1 := procrun.UserNSSysctlFix("user.max_user_namespaces", "15000")
	f2 := procrun.UserNSSysctlFix("kernel.unprivileged_userns_clone", "1")
	extractConf := func(cmd string) string {
		_, after, ok := strings.Cut(cmd, "> ")
		if !ok {
			return ""
		}
		conf, _, _ := strings.Cut(after, " ")
		return conf
	}
	c1, c2 := extractConf(f1), extractConf(f2)
	if c1 == "" || c2 == "" || c1 == c2 {
		t.Fatalf("sysctl fixes share the same file: c1=%q c2=%q", c1, c2)
	}
}

func TestDefaultProbeRunCmdHonoursDeadlineWithDescendantHoldingPipe(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux process-group cancellation test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := defaultProbeDeps().RunCmd(ctx, "/bin/sh", "-c", "sleep 2 & sleep 2")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("RunCmd with expired deadline returned nil error")
	}
	if elapsed > 800*time.Millisecond {
		t.Fatalf("RunCmd blocked for %v past 100ms deadline waiting on descendant pipe", elapsed)
	}
}

func TestBwrapSmokeArgsMatchSharedNamespacePolicy(t *testing.T) {
	args := BwrapSmokeArgs("/bin/true")
	if !slices.Contains(args, "--unshare-cgroup-try") {
		t.Fatalf("BwrapSmokeArgs missing --unshare-cgroup-try: %q", args)
	}
	if slices.Contains(args, "--unshare-cgroup") {
		t.Fatalf("BwrapSmokeArgs must not require strict --unshare-cgroup: %q", args)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--unshare-user",
		"--unshare-ipc",
		"--unshare-pid",
		"--unshare-uts",
		"--unshare-net",
		"--uid " + strconv.Itoa(GuestUID),
		"--gid " + strconv.Itoa(GuestGID),
		"--die-with-parent",
		"--new-session",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("BwrapSmokeArgs missing %q: %q", want, joined)
		}
	}
}

func TestPathExistsRejectsDirectories(t *testing.T) {
	dir := t.TempDir()
	if pathExists(os.Stat, dir) {
		t.Fatalf("pathExists(%q) = true for directory, want false", dir)
	}
	file := filepath.Join(dir, "bwrap")
	if err := os.WriteFile(file, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !pathExists(os.Stat, file) {
		t.Fatalf("pathExists(%q) = false for regular file, want true", file)
	}
}
