package guest

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	// guestShadowFields disables password authentication ('*') while keeping a
	// non-zero last-change day so PAM account validation (pam_unix) accepts the
	// account under sudo -n.
	guestShadowFields = "*:20000:0:99999:7:::"
	guestGShadowRest  = "!::"
)

func sudoShimMarker() string {
	return "# " + brand.Name + "-sudo-hint-shim"
}

// configureGuestShadow keeps /etc/shadow (and /etc/gshadow when present in the
// image) aligned with /etc/passwd and /etc/group so PAM-backed sudo validates
// the agent account while password login remains impossible.
func configureGuestShadow(etcDir string, allowSudo, docker bool) error {
	shadowPath := filepath.Join(etcDir, "shadow")
	fi, statErr := os.Stat(shadowPath)
	if statErr != nil && !os.IsNotExist(statErr) {
		return fmt.Errorf("stat %s: %w", shadowPath, statErr)
	}
	if statErr == nil || allowSudo {
		mode := os.FileMode(0o600)
		var raw []byte
		if statErr == nil {
			mode = fi.Mode().Perm()
			var rerr error
			raw, rerr = os.ReadFile(shadowPath)
			if rerr != nil {
				return fmt.Errorf("read %s: %w", shadowPath, rerr)
			}
		}
		out := ensureShadowEntries(string(raw))
		if werr := writePreservingMode(shadowPath, []byte(out), mode); werr != nil {
			return werr
		}
	}

	gshadowPath := filepath.Join(etcDir, "gshadow")
	gfi, gstatErr := os.Stat(gshadowPath)
	if gstatErr != nil && !os.IsNotExist(gstatErr) {
		return fmt.Errorf("stat %s: %w", gshadowPath, gstatErr)
	}
	if gstatErr == nil {
		mode := gfi.Mode().Perm()
		raw, rerr := os.ReadFile(gshadowPath)
		if rerr != nil {
			return fmt.Errorf("read %s: %w", gshadowPath, rerr)
		}
		out := ensureGShadowEntries(string(raw), docker)
		if werr := writePreservingMode(gshadowPath, []byte(out), mode); werr != nil {
			return werr
		}
	}
	return nil
}

func writePreservingMode(path string, data []byte, mode os.FileMode) error {
	_ = os.Chmod(path, 0o600)
	if err := os.WriteFile(path, data, mode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	return nil
}

func ensureShadowEntries(content string) string {
	var kept []string
	hasRoot := false
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if name == "holder" || name == "agent" {
			continue
		}
		if name == "root" {
			hasRoot = true
		}
		kept = append(kept, line)
	}
	if !hasRoot {
		kept = append([]string{"root:" + guestShadowFields}, kept...)
	}
	kept = append(kept,
		"holder:"+guestShadowFields,
		"agent:"+guestShadowFields,
	)
	return strings.Join(kept, "\n") + "\n"
}

func ensureGShadowEntries(content string, docker bool) string {
	var kept []string
	hasRoot := false
	hasDocker := false
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		name := fields[0]
		if name == "holder" || name == "agent" {
			continue
		}
		if name == "root" {
			hasRoot = true
		}
		if name == "docker" && docker {
			hasDocker = true
			members := splitCommaNonEmpty(fields[3])
			if !slices.Contains(members, "agent") {
				members = append(members, "agent")
			}
			fields[3] = strings.Join(members, ",")
			line = strings.Join(fields, ":")
		}
		kept = append(kept, line)
	}
	if !hasRoot {
		kept = append([]string{"root:" + guestGShadowRest}, kept...)
	}
	kept = append(kept,
		"holder:"+guestGShadowRest,
		"agent:"+guestGShadowRest,
	)
	if docker && !hasDocker {
		kept = append(kept, "docker:!::agent")
	}
	return strings.Join(kept, "\n") + "\n"
}

func splitCommaNonEmpty(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

// configureGuestSudoShim installs a small /usr/local/bin/sudo hint shim when
// sandbox.sudo=true on an image that lacks a sudo binary, so the first sudo
// prints a plain explanation with a Try: hint instead of "sudo: not found".
// It removes the shim whenever sudo is disabled or a real sudo binary exists.
func configureGuestSudoShim(rootDir string, allowSudo bool) error {
	shimPath := filepath.Join(rootDir, "usr", "local", "bin", "sudo")
	marker := sudoShimMarker()
	if !allowSudo || hasGuestSudoBinary(rootDir, marker) {
		if lfi, err := os.Lstat(shimPath); err == nil && lfi.Mode().IsRegular() {
			if raw, rerr := os.ReadFile(shimPath); rerr == nil && strings.Contains(string(raw), marker) {
				if derr := os.Remove(shimPath); derr != nil && !os.IsNotExist(derr) {
					return fmt.Errorf("remove %s: %w", shimPath, derr)
				}
			}
		}
		return nil
	}
	binDir := filepath.Dir(shimPath)
	//nolint:gosec // G301: /usr/local/bin must be world-readable/traversable
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", binDir, err)
	}
	body := fmt.Sprintf("#!/bin/sh\n%s\n"+
		"for _p in /usr/bin/sudo /bin/sudo /usr/sbin/sudo /sbin/sudo /usr/local/sbin/sudo; do\n"+
		"    if [ -f \"$_p\" ] && [ -x \"$_p\" ]; then\n"+
		"        exec \"$_p\" \"$@\"\n"+
		"    fi\n"+
		"done\n"+
		"printf '%%s\\n\\n%%s\\n' \\\n"+
		"    \"sudo is not installed in this session's image.\" \\\n"+
		"    \"Try: pull an image that includes sudo and start the session with --image (or set [sandbox] image in config.toml).\" >&2\n"+
		"exit 127\n", marker)
	//nolint:gosec // G306: executable shim in /usr/local/bin must be mode 0755
	if err := os.WriteFile(shimPath, []byte(body), 0o755); err != nil {
		return fmt.Errorf("write %s: %w", shimPath, err)
	}
	//nolint:gosec // G302: keep shim executable across --keep-system reboots
	if err := os.Chmod(shimPath, 0o755); err != nil {
		return fmt.Errorf("chmod %s: %w", shimPath, err)
	}
	return nil
}

func hasGuestSudoBinary(rootDir, shimMarker string) bool {
	for _, rel := range []string{"usr/bin/sudo", "bin/sudo", "usr/sbin/sudo", "sbin/sudo", "usr/local/sbin/sudo"} {
		if fi, err := os.Stat(filepath.Join(rootDir, rel)); err == nil && !fi.IsDir() && fi.Mode().Perm()&0o111 != 0 {
			return true
		}
	}
	shimPath := filepath.Join(rootDir, "usr", "local", "bin", "sudo")
	lfi, err := os.Lstat(shimPath)
	if err != nil {
		return false
	}
	// Preserve any non-regular entry (including symlinks) or non-shim binary.
	if !lfi.Mode().IsRegular() {
		return true
	}
	raw, rerr := os.ReadFile(shimPath)
	if rerr != nil {
		return true
	}
	return !strings.Contains(string(raw), shimMarker)
}
