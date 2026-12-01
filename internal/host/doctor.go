package host

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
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
	hn, _ := os.Hostname()
	u, _ := user.Current()
	info := HostInfo{Hostname: hn, OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU(),
		MemTotal: MemTotal(), Version: version.Version, Agents: map[string]string{}, MemoryMax: DefaultMemoryMax()}
	if u != nil {
		info.User = u.Username
	}
	if b, err := exec.CommandContext(context.Background(), "uname", "-r").Output(); err == nil {
		info.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
				info.Distro = strings.Trim(v, `"`)
			}
		}
	}
	if h, err := os.UserHomeDir(); err == nil {
		info.DiskFree = DiskFree(h)
	}
	login, err := LoginEnv(15 * time.Second)
	if err != nil {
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
	info.AgentVersions = AgentVersions(bins, login)
	sd := SystemdUser()
	linger := false
	info.Checks = append(info.Checks, Check{ID: "systemd-user-manager", Name: "systemd user manager", OK: sd,
		Detail: map[bool]string{true: "sessions run as user services with memory caps", false: "sessions run as detached processes without memory caps"}[sd]})
	if sd {
		linger = lingerOn()
		info.Checks = append(info.Checks, Check{ID: "linger", Name: "linger", OK: linger,
			Detail: map[bool]string{true: "sessions survive logout", false: "sessions stop when your last login ends"}[linger],
			Fix:    "loginctl enable-linger $USER"})
		mem := memoryDelegated()
		info.Checks = append(info.Checks, Check{ID: "memory-caps", Name: "memory caps", OK: mem,
			Detail: map[bool]string{true: "cgroup v2 memory controller is delegated", false: "the memory controller is not delegated to the user manager"}[mem]})
		if mem {
			info.Checks = append(info.Checks, sessionsMemoryCheck())
			info.Checks = append(info.Checks, AgentMemoryChecks(info.Agents, info.MemTotal, info.MemoryMax)...)
		}
	}
	info.Checks = append(info.Checks, socketsCheck(sd, weakHolders()))
	info.Checks = append(info.Checks, gitScopeCheck()...)
	gt := HasTerminfo("xterm-ghostty")
	info.Checks = append(info.Checks, Check{ID: "ghostty-terminfo", Name: "Ghostty terminfo", OK: gt,
		Detail: map[bool]string{true: "xterm-ghostty is installed", false: "xterm-ghostty is missing; sessions fall back to xterm-256color"}[gt],
		Fix:    "infocmp -x xterm-ghostty | ssh <host> tic -x -"})
	info.Checks = append(info.Checks, Check{ID: "runtime-folder", Name: "runtime folder", OK: true, Detail: paths.RuntimeDir()})
	info.Checks = append(info.Checks, AgentsDiskCheck()...)
	info.Checks = append(info.Checks, IdleDoctor()...)
	kbChecks, kbResults := KernelBugChecks()
	info.Checks = append(info.Checks, kbChecks...)
	info.KernelBugs = kbResults
	info.Checks = append(info.Checks, RuntimePinChecks(time.Now())...)
	info.Checks = append(info.Checks, kvmVirtCheck(runtime.GOOS, exists("/dev/kvm"), readCPUInfoVirt(filepath.Join(procRoot, "cpuinfo")))...)
	RegisterWallDrivers()
	info.Walls = wall.ToAPIProbes(wall.ProbeAll(context.Background()))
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
			Fix:    "update the client and run host upgrade",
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
	u, err := user.Current()
	if err != nil {
		return false
	}
	out, err := exec.CommandContext(context.Background(), "loginctl", "show-user", u.Username, "-p", "Linger", "--value").Output()
	return err == nil && strings.TrimSpace(string(out)) == "yes"
}

// SetupArgs asks the host to prepare itself: linger and terminfo entries.
type SetupArgs = api.SetupArgs

// SetupResult reports each step that setup took.
type SetupResult = api.SetupResult

// Setup turns on linger and installs terminfo entries.
func Setup(a SetupArgs) SetupResult {
	var res SetupResult
	if a.Linger && SystemdUser() {
		if lingerOn() {
			res.Steps = append(res.Steps, Check{ID: "linger", Name: "linger", OK: true, Detail: "already on"})
		} else {
			u, _ := user.Current()
			_ = RecordFootprint(FootprintEntry{Kind: FootprintLinger, Target: u.Username, Before: "off"})
			detail := "turned on"
			err := exec.CommandContext(context.Background(), "loginctl", "enable-linger", u.Username).Run()
			if err != nil {
				// sudo -n never asks for a password: it works only where sudo
				// needs none, and the step says that it was used.
				err = exec.CommandContext(context.Background(), "sudo", "-n", "loginctl", "enable-linger", u.Username).Run()
				detail = "turned on with sudo -n loginctl enable-linger " + u.Username
			}
			ok := err == nil && lingerOn()
			if !ok {
				detail = "could not turn it on"
			}
			res.Steps = append(res.Steps, Check{ID: "linger", Name: "linger", OK: ok, Detail: detail,
				Fix: "sudo loginctl enable-linger " + u.Username})
		}
	}
	if a.Linger {
		res.Steps = append(res.Steps, InstallRestoreUnit())
	}
	for name, src := range a.Terminfo {
		id := "terminfo-" + api.CheckSlug(name)
		if HasTerminfo(name) {
			res.Steps = append(res.Steps, Check{ID: id, Name: "terminfo " + name, OK: true, Detail: "already installed"})
			continue
		}
		err := installTerminfoNamed(name, src)
		ok := err == nil && HasTerminfo(name)
		d := "installed"
		if !ok {
			d = fmt.Sprintf("could not install: %v", err)
		}
		res.Steps = append(res.Steps, Check{ID: id, Name: "terminfo " + name, OK: ok, Detail: d})
	}
	return res
}

// installTerminfoNamed compiles a terminfo source into ~/.terminfo and records
// the added entry in footprint.json before modifying disk.
func installTerminfoNamed(name, src string) error {
	f, err := os.CreateTemp("", "terminfo-*")
	if err != nil {
		return fmt.Errorf("write the terminfo source: %w", err)
	}
	_, _ = f.WriteString(src)
	f.Close()
	defer os.Remove(f.Name())
	home, _ := os.UserHomeDir()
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
		_ = RecordFootprint(FootprintEntry{
			Kind:   FootprintTerminfo,
			Target: name,
			Path:   expectedTerminfoPath(tiDir, name),
			Before: beforeState,
		})
	}
	out, err := exec.CommandContext(context.Background(), "tic", "-x", "-o", tiDir, f.Name()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("tic: %w: %s", err, strings.TrimSpace(string(out)))
	}
	for _, p := range terminfoFilesUnder(tiDir) {
		if !beforeSet[p] {
			target := name
			if target == "" {
				target = filepath.Base(p)
			}
			_ = RecordFootprint(FootprintEntry{
				Kind:   FootprintTerminfo,
				Target: target,
				Path:   p,
				Before: beforeState,
			})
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
