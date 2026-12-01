package guestenv

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// IsForbiddenHostSource reports whether src is a sensitive host directory
// (root, system binary/config directories, or the host user's home) that must
// never be bind-mounted into a sandbox.
func IsForbiddenHostSource(src, hostHome string) bool {
	c := filepath.Clean(src)
	switch c {
	case "/", "/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64":
		return true
	}
	return hostHome != "" && c == filepath.Clean(hostHome)
}

// ValidateRootfs checks that rootfs is an existing non-forbidden directory
// unpacked from a session image.
func ValidateRootfs(wallLabel, rootfs, hostHome string, stat func(string) (fs.FileInfo, error)) error {
	if strings.TrimSpace(rootfs) == "" {
		return errors.New(wallLabel + ": missing session image root file system. Try: run " + brand.Name + " image pull default <host>")
	}
	if !filepath.IsAbs(rootfs) {
		return fmt.Errorf("%s: session image root file system %q must be an absolute path. Try: re-pull the session image", wallLabel, rootfs)
	}
	clean := filepath.Clean(rootfs)
	if IsForbiddenHostSource(clean, hostHome) {
		return fmt.Errorf("%s: refusing to use host directory %q as the session root file system. Try: pull a session image first", wallLabel, rootfs)
	}
	fi, err := stat(clean)
	if err != nil || !fi.IsDir() {
		return fmt.Errorf("%s: session image root file system %q is missing. Try: run "+brand.Name+" image pull default <host>", wallLabel, rootfs)
	}
	return nil
}

// ValidateSeedStageHost checks that an optional seed-stage directory is an
// absolute non-forbidden host path.
func ValidateSeedStageHost(wallLabel, seedStageHost, hostHome string) error {
	if seedStageHost == "" {
		return nil
	}
	if !filepath.IsAbs(seedStageHost) {
		return errors.New(wallLabel + ": seed stage folder must be an absolute path. Try: check session state paths")
	}
	if IsForbiddenHostSource(seedStageHost, hostHome) {
		return fmt.Errorf("%s: refusing to mount host folder %q into the sandbox. Try: use the session image and session workspace only", wallLabel, seedStageHost)
	}
	return nil
}

// ValidateStateDir checks that rel is a safe relative folder under guestHome
// and neither matches nor contains any shell startup, agent hook or git config
// path (isolation spec 6.11, 7.1, 17.5).
func ValidateStateDir(wallLabel, rel string) error {
	if strings.TrimSpace(rel) == "" || strings.ContainsAny(rel, "\x00\r\n\\") {
		return fmt.Errorf("%s: invalid state dir %q. Try: use a relative path under the guest home", wallLabel, rel)
	}
	clean := filepath.ToSlash(filepath.Clean(rel))
	if clean == "." || clean == "" || strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("%s: invalid state dir %q. Try: use a relative path under the guest home", wallLabel, rel)
	}
	if matched, bad := sandbox.OverlapsRefusedPersistPath(clean); bad {
		if matched == clean {
			return fmt.Errorf("%s: refusing to persist startup file %q across starts. Try: keep data folders only", wallLabel, rel)
		}
		return fmt.Errorf("%s: refusing to persist %q because it overlaps startup path %q. Try: persist a data subfolder instead", wallLabel, rel, matched)
	}
	for _, gitPath := range []string{".gitconfig", ".config/git"} {
		if clean == gitPath || strings.HasPrefix(clean, gitPath+"/") || strings.HasPrefix(gitPath, clean+"/") {
			return fmt.Errorf("%s: refusing to persist %q because it overlaps git configuration %q. Try: keep data folders only", wallLabel, rel, gitPath)
		}
	}
	return nil
}
