package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
)

// Check is one line of the host doctor.
type Check = api.Check

// HostInfo is what the host doctor reports about the host.
type HostInfo = api.HostInfo

// DiskFree returns the bytes available to the user on the file system of path.
// Tests may replace it for deterministic host doctor and capability snapshots.
var DiskFree = diskFree

// Doctor inspects the host.
func Doctor() HostInfo {
	return DoctorContext(context.Background())
}

// DoctorContext inspects the host, bounding every subprocess and wall probe
// by ctx as well as per-command deadlines.
func DoctorContext(ctx context.Context) HostInfo {
	hn, _ := os.Hostname()
	u, _ := user.Current()
	info := HostInfo{Hostname: hn, OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU(),
		MemTotal: MemTotal(), Version: version.Version, Agents: map[string]string{}, MemoryMax: DefaultMemoryMax()}
	if u != nil {
		info.User = u.Username
	}
	info.Kernel = probeKernel(ctx)
	info.Distro = readOSPrettyName("/etc/os-release")
	if h, err := os.UserHomeDir(); err == nil {
		info.DiskFree = DiskFree(h)
	}
	login, loginErr := LoginEnvContext(ctx, 15*time.Second)
	if loginErr != nil {
		login = os.Environ()
	}
	path := envValue(login, "PATH")
	bins := map[string]string{} // the agents' own programs, without the shell
	for _, a := range agents.All() {
		for _, b := range a.Binaries {
			if b == "$SHELL" {
				info.Agents[a.Kind] = LoginShell()
				break
			}
			if p, err := lookPath(b, path); err == nil {
				info.Agents[a.Kind], bins[a.Kind] = p, p
				break
			}
		}
	}
	info.AgentVersions = AgentVersionsContext(ctx, bins, login)
	if loginErr != nil {
		info.Checks = append(info.Checks, Check{
			ID:     "login-env",
			Name:   "login shell environment",
			OK:     false,
			Detail: fmt.Sprintf("could not read login shell environment (%v); fell back to process environment", loginErr),
			Fix:    "Check your login shell startup files for errors or slow commands.",
		})
	}
	sd := SystemdUser() //nolint:contextcheck // SystemdUser uses bounded internal probes
	linger := false
	info.Checks = append(info.Checks, Check{ID: "systemd-user-manager", Name: "systemd user manager", OK: sd,
		Detail: map[bool]string{true: "sessions run as user services with memory caps", false: "sessions run as detached processes without memory caps"}[sd]})
	if sd {
		linger = lingerOnContext(ctx)
		info.Checks = append(info.Checks, Check{ID: "linger", Name: "linger", OK: linger,
			Detail: map[bool]string{true: "sessions survive logout", false: "sessions stop when your last login ends"}[linger],
			Fix:    "loginctl enable-linger $USER"})
		mem := memoryDelegated()
		info.Checks = append(info.Checks, Check{ID: "memory-caps", Name: "memory caps", OK: mem,
			Detail: map[bool]string{true: "cgroup v2 memory controller is delegated", false: "the memory controller is not delegated to the user manager"}[mem]})
		if mem {
			info.Checks = append(info.Checks, sessionsMemoryCheck()) //nolint:contextcheck // sliceLimit uses bounded systemd queries
			info.Checks = append(info.Checks, AgentMemoryChecks(info.Agents, info.MemTotal, info.MemoryMax)...)
		}
	}
	info.Checks = append(info.Checks, socketsCheck(sd, weakHolders())) //nolint:contextcheck // weakHolders uses bounded per-holder timeouts
	info.Checks = append(info.Checks, gitScopeCheck()...)              //nolint:contextcheck // gitScopeCheck uses bounded systemd probes
	gt := HasTerminfoContext(ctx, "xterm-ghostty")
	info.Checks = append(info.Checks, Check{ID: "ghostty-terminfo", Name: "Ghostty terminfo", OK: gt,
		Detail: map[bool]string{true: "xterm-ghostty is installed", false: "xterm-ghostty is missing; sessions fall back to xterm-256color"}[gt],
		Fix:    "infocmp -x xterm-ghostty | ssh <host> tic -x -"})
	info.Checks = append(info.Checks, Check{ID: "runtime-folder", Name: "runtime folder", OK: true, Detail: paths.RuntimeDir()})
	info.Checks = append(info.Checks, AgentsDiskCheck()...)
	info.Checks = append(info.Checks, IdleDoctor()...) //nolint:contextcheck // IdleDoctor uses bounded internal probes
	kbChecks, kbResults := KernelBugChecks()           //nolint:contextcheck // KernelBugChecks uses bounded internal probes
	info.Checks = append(info.Checks, kbChecks...)
	info.KernelBugs = kbResults
	info.Checks = append(info.Checks, RuntimePinChecks(time.Now())...)
	info.Checks = append(info.Checks, kvmVirtCheck(runtime.GOOS, exists("/dev/kvm"), readCPUInfoVirt(filepath.Join(procRoot, "cpuinfo")))...)
	pctx, pcancel := context.WithTimeout(ctx, 10*time.Second)
	info.Walls = wall.ToAPIProbes(wall.ProbeDrivers(pctx, AllWallDrivers()))
	pcancel()
	info.HostTime = time.Now().UTC()
	info.Drain = CurrentDrain()
	info.Health = CollectHealthWith(sd, linger)
	return info
}

// kvmVirtCheck reports the homelab VM hint when /dev/kvm is missing and
// /proc/cpuinfo lacks both vmx and svm (isolation spec 18.5).
func kvmVirtCheck(osName string, kvmPresent bool, cpuVirt string) []Check {
	if osName != "linux" || kvmPresent || cpuVirt != "" {
		return nil
	}
	return []Check{{
		ID:     "kvm-virt",
		Name:   "KVM virtualisation",
		OK:     false,
		Detail: "no /dev/kvm and no vmx or svm CPU flag",
		Fix:    api.NoKVMVirtHint,
	}}
}

// RuntimePinChecks returns host doctor checks showing the age and end-of-life
// date of each pinned runtime (isolation spec 20.9 #5).
func RuntimePinChecks(now time.Time) []Check {
	pins, err := supply.DefaultRuntimePins()
	if err != nil {
		return []Check{{
			ID:     "runtime-pins",
			Name:   "runtime pins",
			OK:     false,
			Detail: err.Error(),
			Fix:    "Update the client and run `" + brand.Name + " host upgrade`.",
		}}
	}
	out := make([]Check, 0, len(pins))
	for _, pin := range pins {
		detail, fix, ok, valid := supply.PinAgeCheck(pin, now)
		if !valid {
			continue
		}
		slug := api.CheckSlug(pin.Name)
		if slug == "" {
			slug = api.CheckSlug(pin.Kind)
		}
		out = append(out, Check{ID: "runtime-pin-" + slug, Name: "runtime pin", OK: ok, Detail: detail, Fix: fix})
	}
	return out
}

func lingerOn() bool {
	return lingerOnContext(context.Background())
}

func lingerOnContext(ctx context.Context) bool {
	u, err := user.Current()
	if err != nil || u == nil || strings.TrimSpace(u.Username) == "" {
		return false
	}
	out, err := runBoundedOutput(ctx, 4<<10, "loginctl", "show-user", u.Username, "-p", "Linger", "--value")
	return err == nil && strings.TrimSpace(string(out)) == "yes"
}

// SetupArgs asks the host to prepare itself: linger and terminfo entries.
type SetupArgs = api.SetupArgs

// SetupResult reports each step that setup took.
type SetupResult = api.SetupResult

// Setup turns on linger and installs terminfo entries.
func Setup(a SetupArgs) SetupResult {
	return SetupContext(context.Background(), a)
}

// SetupContext is Setup bounded by ctx and per-command deadlines.
func SetupContext(ctx context.Context, a SetupArgs) SetupResult {
	var res SetupResult
	if a.Linger && SystemdUser() { //nolint:contextcheck // SystemdUser uses bounded internal probes
		res.Steps = append(res.Steps, setupLingerStep(ctx))
	}
	if a.Linger {
		res.Steps = append(res.Steps, InstallRestoreUnit()) //nolint:contextcheck // InstallRestoreUnit uses bounded systemd calls
	}
	for name, src := range a.Terminfo {
		id := "terminfo-" + api.CheckSlug(name)
		if HasTerminfoContext(ctx, name) {
			res.Steps = append(res.Steps, Check{ID: id, Name: "terminfo " + name, OK: true, Detail: "already installed"})
			continue
		}
		err := installTerminfoNamedContext(ctx, name, src)
		ok := err == nil && HasTerminfoContext(ctx, name)
		d := "installed"
		fix := ""
		switch {
		case err != nil:
			d = fmt.Sprintf("could not install: %v", err)
		case !ok:
			d = "installed with tic, but infocmp still cannot find " + name
			fix = "Check ~/.terminfo and verify infocmp is installed on this host."
		}
		res.Steps = append(res.Steps, Check{ID: id, Name: "terminfo " + name, OK: ok, Detail: d, Fix: fix})
	}
	return res
}

func setupLingerStep(ctx context.Context) Check {
	if lingerOnContext(ctx) {
		return Check{ID: "linger", Name: "linger", OK: true, Detail: "already on"}
	}
	u, uerr := user.Current()
	if uerr != nil || u == nil || strings.TrimSpace(u.Username) == "" {
		detail := "could not determine current user"
		if uerr != nil {
			detail += ": " + uerr.Error()
		}
		return Check{
			ID: "linger", Name: "linger", OK: false, Detail: detail,
			Fix: "sudo loginctl enable-linger $USER",
		}
	}
	if ferr := RecordFootprintContext(ctx, FootprintEntry{Kind: FootprintLinger, Target: u.Username, Before: "off"}); ferr != nil {
		return Check{
			ID: "linger", Name: "linger", OK: false,
			Detail: "could not record host footprint: " + ferr.Error(),
			Fix:    "Check permissions on " + homeRel(paths.FootprintFile(), "") + " and try again.",
		}
	}
	detail := "turned on"
	_, err := runBoundedCombinedOutput(ctx, "loginctl", "enable-linger", u.Username)
	if err != nil {
		// sudo -n never asks for a password: it works only where sudo
		// needs none, and the step says that it was used.
		_, err = runBoundedCombinedOutput(ctx, "sudo", "-n", "loginctl", "enable-linger", u.Username)
		detail = "turned on with sudo -n loginctl enable-linger " + u.Username
	}
	ok := err == nil && lingerOnContext(ctx)
	if !ok {
		detail = "could not turn it on"
	}
	return Check{
		ID: "linger", Name: "linger", OK: ok, Detail: detail,
		Fix: "sudo loginctl enable-linger " + u.Username,
	}
}

// installTerminfoNamed compiles a terminfo source into ~/.terminfo and records
// the added entry in footprint.json before modifying disk.
func installTerminfoNamed(name, src string) error {
	return installTerminfoNamedContext(context.Background(), name, src)
}

func installTerminfoNamedContext(ctx context.Context, name, src string) error {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		if err == nil {
			err = errors.New("empty home directory")
		}
		return fmt.Errorf("resolve home directory for terminfo: %w", err)
	}
	f, err := os.CreateTemp("", "terminfo-*")
	if err != nil {
		return fmt.Errorf("write the terminfo source: %w", err)
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)
	if _, err := f.WriteString(src); err != nil {
		_ = f.Close()
		return fmt.Errorf("write the terminfo source: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close the terminfo source: %w", err)
	}
	tiDir := filepath.Join(home, ".terminfo")
	beforeState := "absent"
	if !exists(tiDir) {
		beforeState = "dir_absent"
	}
	beforeFiles := terminfoFilesUnder(tiDir)
	beforeSet := make(map[string]bool, len(beforeFiles))
	for _, p := range beforeFiles {
		beforeSet[p] = true
	}
	if name != "" {
		if err := RecordFootprintContext(ctx, FootprintEntry{
			Kind:   FootprintTerminfo,
			Target: name,
			Path:   expectedTerminfoPath(tiDir, name),
			Before: beforeState,
		}); err != nil {
			return fmt.Errorf("record host footprint: %w", err)
		}
	}
	out, err := runBoundedCombinedOutput(ctx, "tic", "-x", "-o", tiDir, tmpPath)
	if err != nil {
		return fmt.Errorf("tic: %w: %s", err, strings.TrimSpace(string(out)))
	}
	for _, p := range terminfoFilesUnder(tiDir) {
		if !beforeSet[p] {
			target := name
			if target == "" {
				target = filepath.Base(p)
			}
			if err := RecordFootprintContext(ctx, FootprintEntry{
				Kind:   FootprintTerminfo,
				Target: target,
				Path:   p,
				Before: beforeState,
			}); err != nil {
				return fmt.Errorf("record host footprint for %s: %w", p, err)
			}
		}
	}
	return nil
}

func expectedTerminfoPath(tiDir, name string) string {
	if name == "" {
		return tiDir
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(tiDir, strconv.FormatUint(uint64(name[0]), 16), name)
	}
	return filepath.Join(tiDir, name[:1], name)
}
