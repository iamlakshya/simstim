package microvm

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

// DevKVMPath is the Linux KVM character device path.
const DevKVMPath = "/dev/kvm"

// DefaultCurrentUser returns the current OS username, or "" so KVMAccessFix
// falls back to "$USER" outside single quotes.
func DefaultCurrentUser() string {
	if u, err := user.Current(); err == nil && u != nil && u.Username != "" {
		return u.Username
	}
	return ""
}

// DefaultRunCmd executes name with args using bounded output capture,
// process-group cancellation and WaitDelay via procrun.RunCmd.
func DefaultRunCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	return procrun.RunCmd(ctx, name, args...)
}

// DetectVirt queries systemd-detect-virt when installed, returning "" when
// absent, bare metal ("none"), or failing.
func DetectVirt(ctx context.Context) string {
	p, err := exec.LookPath("systemd-detect-virt")
	if err != nil {
		return ""
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	stdout := procrun.NewBoundedBuffer(4096)
	if err := procrun.RunCmdIO(tctx, stdout, io.Discard, p); err != nil {
		return ""
	}
	v := strings.TrimSpace(stdout.String())
	if v == "" || v == "none" {
		return ""
	}
	return v
}

// ProbeKVM verifies /dev/kvm existence and read-write KVM API v12 access,
// recording probe facts, Reason and Fix on failure.
func ProbeKVM(
	p *wall.Probe,
	stat func(string) (os.FileInfo, error),
	checkKVMRW func(string) error,
	lookPath func(string) (string, error),
	currentUser func() string,
) bool {
	if stat == nil {
		stat = os.Stat
	}
	if _, err := stat(DevKVMPath); err != nil {
		p.Facts["kvm"] = "absent"
		p.Reason = "the microvm wall needs /dev/kvm, and this host has none"
		p.Fix = "enable KVM or nested virtualisation on this host, or use the process wall"
		return false
	}
	p.Facts["kvm"] = "present"
	if checkKVMRW != nil {
		if err := checkKVMRW(DevKVMPath); err != nil {
			p.Facts["kvm_usable"] = "false"
			username := ""
			if currentUser != nil {
				username = currentUser()
			}
			displayUser := username
			if displayUser == "" {
				displayUser = "$USER"
			}
			p.Reason = fmt.Sprintf("/dev/kvm is not accessible to %s (%v)", displayUser, err)
			p.Fix = KVMAccessFix(username, HasBin(lookPath, "setfacl"))
			return false
		}
	}
	p.Facts["kvm_usable"] = "true"
	p.Facts["kvm_api"] = "12"
	return true
}

// RuntimeProbeItem describes one pinned runtime artefact to locate and verify
// during a microvm capability probe.
type RuntimeProbeItem struct {
	Key   string
	Label string
	Path  string
	SHA   string
	Dst   *string
}

// ProbeRuntimeItems locates every item in items (preferring the content-addressed
// artefact store when artefactFile is provided), verifies SHA-256 on every item
// that carries a pinned digest, and records facts on p.
func ProbeRuntimeItems(
	p *wall.Probe,
	items []RuntimeProbeItem,
	runtimeDir, installCmd, kernelVersion string,
	stat func(string) (os.FileInfo, error),
	artefactFile func(string) string,
	verifySHA256 func(path, wantHex string) error,
) bool {
	for _, item := range items {
		found := ""
		if artefactFile != nil && item.SHA != "" {
			if cand := artefactFile(item.SHA); cand != "" && PathExists(stat, cand) {
				found = cand
			}
		}
		if found == "" && item.Path != "" && PathExists(stat, item.Path) {
			found = item.Path
		}
		if found == "" {
			p.Facts[item.Key] = "missing"
			p.Reason = fmt.Sprintf("%s is not installed in %s", item.Label, runtimeDir)
			p.Fix = installCmd
			return false
		}
		if verifySHA256 != nil && item.SHA != "" {
			if err := verifySHA256(found, item.SHA); err != nil {
				p.Facts[item.Key] = "digest_mismatch"
				p.Reason = fmt.Sprintf("pinned %s in the artefact store failed SHA-256 verification", item.Label)
				p.Fix = installCmd
				return false
			}
			if item.Key == "vmm" {
				p.Facts["vmm_sha256"] = item.SHA
			}
		}
		p.Facts[item.Key] = found
		if item.Key == "kernel" && kernelVersion != "" {
			p.Facts["kernel_version"] = kernelVersion
		}
		if item.Dst != nil {
			*item.Dst = found
		}
	}
	return true
}

// RecordToolsFact records the resolved content-addressed or legacy tools image
// paths on p.Facts, or "auto" when the image will be built on demand.
func RecordToolsFact(
	p *wall.Probe,
	stat func(string) (os.FileInfo, error),
	helperBin func() (string, error),
	toolsDir func() string,
	fallbackToolsPath string,
) {
	for _, cand := range toolsFactCandidates(stat, helperBin, toolsDir, fallbackToolsPath) {
		if PathExists(stat, cand) && PathExists(stat, cand+".json") {
			p.Facts["tools"] = cand
			p.Facts["tools_meta"] = cand + ".json"
			return
		}
	}
	p.Facts["tools"] = "auto"
}

func toolsFactCandidates(
	stat func(string) (os.FileInfo, error),
	helperBin func() (string, error),
	toolsDir func() string,
	fallbackToolsPath string,
) []string {
	var candidates []string
	if helperBin != nil {
		if exe, err := helperBin(); err == nil && exe != "" {
			if sha, herr := FileSHA256(exe); herr == nil {
				dir := ""
				if toolsDir != nil {
					dir = toolsDir()
				}
				siblingVT := filepath.Join(filepath.Dir(filepath.Clean(exe)), brand.VTBinary)
				if PathExists(stat, siblingVT) {
					if vtSHA, verr := FileSHA256(siblingVT); verr == nil {
						candidates = append(candidates, ToolsImagePathForInputs(dir, sha, vtSHA, brand.VTBinary, 0))
					}
				}
				candidates = append(candidates, ToolsImagePath(dir, sha))
			}
		}
	}
	if fallbackToolsPath != "" {
		candidates = append(candidates, fallbackToolsPath)
	}
	return candidates
}

// PathExists reports whether p exists and is not a directory according to stat.
func PathExists(stat func(string) (os.FileInfo, error), p string) bool {
	if stat == nil || p == "" {
		return false
	}
	fi, err := stat(p)
	return err == nil && !fi.IsDir()
}

// HasBin reports whether name is resolvable via lookPath.
func HasBin(lookPath func(string) (string, error), name string) bool {
	if lookPath == nil {
		return false
	}
	p, err := lookPath(name)
	return err == nil && p != ""
}

// KVMAccessFix builds a single-sudo shell hint for granting /dev/kvm access.
// When username is empty, "$USER" stays outside single quotes so the caller's
// shell expands it; known usernames are shell-quoted to prevent injection.
func KVMAccessFix(username string, hasSetfacl bool) string {
	arg := `"$USER"`
	if username != "" && username != "$USER" {
		arg = ShellArg(username)
	}
	if hasSetfacl {
		return `sudo sh -c 'setfacl -m "u:$1:rw" /dev/kvm && usermod -aG kvm "$1"' _ ` + arg
	}
	return "sudo usermod -aG kvm " + arg
}

// ShellArg quotes s safely for POSIX shells when it contains non-word characters.
func ShellArg(s string) string {
	if s != "" && isSafeShellWord(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isSafeShellWord(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}
