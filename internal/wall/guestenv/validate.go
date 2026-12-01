package guestenv

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// MountSpec holds the host and guest mount paths validated by both the process
// and gVisor walls before building a sandbox plan.
type MountSpec struct {
	SessionID        string
	HelperExe        string
	RequireHelperExe bool
	Rootfs           string
	WorkspaceHost    string
	WorkspaceGuest   string
	GuestHome        string
	StateHost        string
	StateDirs        []string
	CacheHost        string
	CacheDirs        []string
	KeepHost         string
	KeepFiles        []string
	SeedStageHost    string
	ExtraRO          []PreparedMount
	ExtraRW          []PreparedMount
}

// ValidateMountSpec enforces the shared host-filesystem isolation and guest
// path rules for both process and gVisor sandboxes.
func ValidateMountSpec(wallLabel string, spec MountSpec, stat func(string) (fs.FileInfo, error), homeDir func() (string, error)) error {
	if strings.TrimSpace(spec.SessionID) == "" {
		return errors.New(wallLabel + ": missing session ID. Try: start sessions through the host helper")
	}
	if spec.RequireHelperExe && !filepath.IsAbs(spec.HelperExe) {
		return errors.New(wallLabel + ": helper executable must be an absolute path. Try: check the host helper installation")
	}
	if homeDir == nil {
		homeDir = os.UserHomeDir
	}
	hostHome, err := homeDir()
	if err != nil {
		return fmt.Errorf("%s: resolve host home folder: %w. Try: set HOME to the host user's home directory", wallLabel, err)
	}
	if err := ValidateRootfs(wallLabel, spec.Rootfs, hostHome, stat); err != nil {
		return err
	}
	if err := validateWorkspaceHost(wallLabel, spec.WorkspaceHost, hostHome); err != nil {
		return err
	}
	guestHome, err := api.CheckGuestHomePath(spec.GuestHome)
	if err != nil {
		return fmt.Errorf("%s: %w", wallLabel, err)
	}
	if _, err := api.CheckGuestWorkspacePath(spec.WorkspaceGuest, guestHome); err != nil {
		return fmt.Errorf("%s: %w", wallLabel, err)
	}
	if err := validateStateCacheKeep(wallLabel, spec, hostHome); err != nil {
		return err
	}
	if err := ValidateSeedStageHost(wallLabel, spec.SeedStageHost, hostHome); err != nil {
		return err
	}
	for _, m := range append(slices.Clone(spec.ExtraRO), spec.ExtraRW...) {
		if !filepath.IsAbs(m.Source) || !filepath.IsAbs(m.Dest) {
			return fmt.Errorf("%s: mount %q -> %q must use absolute paths. Try: use full paths", wallLabel, m.Source, m.Dest)
		}
		if IsForbiddenHostSource(m.Source, hostHome) {
			return fmt.Errorf("%s: refusing to mount host folder %q into the sandbox. Try: use the session image and session workspace only", wallLabel, m.Source)
		}
	}
	return nil
}

func validateWorkspaceHost(wallLabel, workspaceHost, hostHome string) error {
	if !filepath.IsAbs(workspaceHost) {
		return errors.New(wallLabel + ": host workspace must be an absolute path. Try: pass --dir with a full path")
	}
	cleanHost := filepath.Clean(workspaceHost)
	if cleanHost == "/" {
		return errors.New(wallLabel + ": refusing to mount / as the workspace. Try: choose a project directory with --dir")
	}
	if hostHome != "" && cleanHost == filepath.Clean(hostHome) {
		return errors.New(wallLabel + ": refusing to mount the host home folder as the workspace. Try: choose a project directory with --dir")
	}
	return nil
}

func validateStateCacheKeep(wallLabel string, spec MountSpec, hostHome string) error {
	for _, rel := range spec.StateDirs {
		if err := ValidateStateDir(wallLabel, rel); err != nil {
			return err
		}
	}
	if len(spec.StateDirs) > 0 {
		if err := validateHostMountBase(wallLabel, "state", spec.StateHost, "check session state paths", hostHome); err != nil {
			return err
		}
	}
	for _, rel := range spec.CacheDirs {
		if _, err := sandbox.ValidateCachePath(rel); err != nil {
			return fmt.Errorf("%s: %w", wallLabel, err)
		}
	}
	if len(spec.CacheDirs) > 0 {
		if err := validateHostMountBase(wallLabel, "cache", spec.CacheHost, "check session cache paths", hostHome); err != nil {
			return err
		}
	}
	for _, rel := range spec.KeepFiles {
		if _, err := sandbox.CheckKeepPath(rel); err != nil {
			return fmt.Errorf("%s: %s (%w). Try: remove startup files from sandbox.keep", wallLabel, api.KeepRefusedCode, err)
		}
	}
	if len(spec.KeepFiles) > 0 {
		if err := validateHostMountBase(wallLabel, "keep", spec.KeepHost, "check session state paths", hostHome); err != nil {
			return err
		}
	}
	return nil
}

func validateHostMountBase(wallLabel, kind, hostPath, absHint, hostHome string) error {
	if !filepath.IsAbs(hostPath) {
		return fmt.Errorf("%s: %s folder must be an absolute path when %s entries are set. Try: %s", wallLabel, kind, kind, absHint)
	}
	if IsForbiddenHostSource(hostPath, hostHome) {
		return fmt.Errorf("%s: refusing to mount host folder %q into the sandbox. Try: use the session image and session workspace only", wallLabel, hostPath)
	}
	return nil
}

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
