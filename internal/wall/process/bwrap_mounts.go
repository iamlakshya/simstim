package process

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/guestenv"
)

// guaranteedRootfsTopDirs are top-level mountpoint directories created by
// image.ExtractRootfs in every unpacked session rootfs before sealing.
var guaranteedRootfsTopDirs = map[string]bool{
	"/home": true,
	"/work": true,
	"/mnt":  true,
	"/opt":  true,
	"/var":  true,
	"/tmp":  true,
	"/run":  true,
}

type mountLayout struct {
	guestHome       string
	homeTop         string
	wsTop           string
	wsTmpBase       string
	wsInTmp         bool
	wsInsideHome    bool
	homeParentTmpfs bool
	varOverlay      bool
}

func topLevelDir(p string) string {
	clean := path.Clean(filepath.ToSlash(p))
	if !strings.HasPrefix(clean, "/") || clean == "/" {
		return ""
	}
	seg, _, _ := strings.Cut(clean[1:], "/")
	if seg == "" {
		return ""
	}
	return "/" + seg
}

// writableTmpBase reports whether p lies strictly inside /tmp or /var/tmp,
// which are always mounted as writable tmpfs before HOME and workspace mounts.
func writableTmpBase(p string) (string, bool) {
	clean := path.Clean(filepath.ToSlash(p))
	switch {
	case strings.HasPrefix(clean, "/var/tmp/"):
		return "/var/tmp", true
	case strings.HasPrefix(clean, "/tmp/"):
		return "/tmp", true
	default:
		return "", false
	}
}

func rootfsHasTopDir(rootfs, top string, fsOps planFS) bool {
	if top == "" {
		return true
	}
	if guaranteedRootfsTopDirs[top] {
		return true
	}
	if fsOps.stat == nil {
		return false
	}
	fi, err := fsOps.stat(filepath.Join(rootfs, strings.TrimPrefix(top, "/")))
	return err == nil && fi.IsDir()
}

// needsWritableRoot reports whether any mirrored HOME, workspace, or extra RW
// mount lives under a top-level directory (such as /Users on macOS) absent from
// the read-only session rootfs. When true, bwrap keeps its own tmpfs root,
// bind-mounts every top-level entry from the session rootfs read-only, creates
// the mirrored parents, and finishes with --remount-ro /.
func needsWritableRoot(spec Spec, guestHome string, fsOps planFS) bool {
	for _, p := range []string{guestHome, spec.WorkspaceGuest} {
		if _, inTmp := writableTmpBase(p); inTmp {
			continue
		}
		if !rootfsHasTopDir(spec.Rootfs, topLevelDir(p), fsOps) {
			return true
		}
	}
	for _, m := range spec.ExtraRW {
		if _, inTmp := writableTmpBase(m.Dest); inTmp {
			continue
		}
		if !rootfsHasTopDir(spec.Rootfs, topLevelDir(m.Dest), fsOps) {
			return true
		}
	}
	return false
}

func syntheticEtcFiles(shareNet bool, guestHome string, readFile func(string) ([]byte, error)) []BindData {
	files := guestenv.SyntheticEtcFiles(guestHome, shareNet, readFile)
	out := make([]BindData, len(files))
	for i, f := range files {
		out[i] = BindData{
			Name: "etc-" + f.Name,
			Dest: f.Dest,
			Data: f.Data,
		}
	}
	return out
}

func appendWritableMounts(args []string, spec Spec, guestRun, guestHome string, writableRoot bool, fsOps planFS) (outArgs, statePaths, cachePaths []string, err error) {
	homeTmpBase, homeInTmp := writableTmpBase(guestHome)
	wsTmpBase, wsInTmp := writableTmpBase(spec.WorkspaceGuest)
	homeTop := topLevelDir(guestHome)
	wsTop := topLevelDir(spec.WorkspaceGuest)
	wsInsideHome := spec.WorkspaceGuest == guestHome || strings.HasPrefix(spec.WorkspaceGuest, guestHome+"/")

	// Fedora Silverblue/Ostree-style paths under /var (outside /var/tmp) need a
	// writable tmpfs /var populated with RO binds of the image's /var entries so
	// /var/tmp and /var/lib remain intact before /var is remounted read-only.
	varOverlay := (!homeInTmp && homeTop == "/var") || (!wsInTmp && !wsInsideHome && wsTop == "/var")

	args = append(args, "--tmpfs", "/tmp")
	if varOverlay {
		args, err = appendVarOverlay(args, spec.Rootfs, fsOps)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	args = append(args,
		"--tmpfs", "/var/tmp",
		"--tmpfs", "/run",
		"--perms", "0700", "--dir", guestRun,
	)
	if spec.SeedStageHost != "" {
		args = append(args, "--ro-bind", spec.SeedStageHost, guestRun+"/seed-stage")
	}

	homeTopInRootfs := rootfsHasTopDir(spec.Rootfs, homeTop, fsOps)
	homeParentTmpfs := !homeInTmp && !varOverlay && homeTopInRootfs && (guestHome != GuestHome || (!wsInsideHome && !wsInTmp && wsTop == homeTop))

	switch {
	case homeInTmp:
		args = appendIntermediateDirs(args, homeTmpBase, guestHome)
	case varOverlay && homeTop == "/var":
		args = appendIntermediateDirs(args, "/var", guestHome)
	case homeParentTmpfs:
		args = append(args, "--perms", "0755", "--tmpfs", homeTop)
		args = appendIntermediateDirs(args, homeTop, guestHome)
	case !homeTopInRootfs:
		args = appendIntermediateDirs(args, "/", guestHome)
	}
	args = append(args, "--perms", "0700", "--tmpfs", guestHome)

	args, statePaths, cachePaths = appendHomeSubMounts(args, spec, guestRun, guestHome)

	var workRW, mntRW, otherRW []Mount
	for _, m := range spec.ExtraRW {
		switch {
		case strings.HasPrefix(m.Dest, "/work/"):
			workRW = append(workRW, m)
		case strings.HasPrefix(m.Dest, "/mnt/"):
			mntRW = append(mntRW, m)
		default:
			otherRW = append(otherRW, m)
		}
	}

	layout := mountLayout{
		guestHome:       guestHome,
		homeTop:         homeTop,
		wsTop:           wsTop,
		wsTmpBase:       wsTmpBase,
		wsInTmp:         wsInTmp,
		wsInsideHome:    wsInsideHome,
		homeParentTmpfs: homeParentTmpfs,
		varOverlay:      varOverlay,
	}
	args = appendWorkspaceMounts(args, spec, layout, workRW, fsOps)
	if homeParentTmpfs {
		args = append(args, "--remount-ro", homeTop)
	}
	if varOverlay {
		args = append(args, "--remount-ro", "/var")
	}
	if len(mntRW) > 0 {
		args = append(args, "--perms", "0755", "--tmpfs", "/mnt")
		for _, m := range mntRW {
			args = append(args, "--bind", m.Source, m.Dest)
		}
		args = append(args, "--remount-ro", "/mnt")
	}
	for _, m := range otherRW {
		args = append(args, "--bind", m.Source, m.Dest)
	}
	if writableRoot {
		args = append(args, "--remount-ro", "/")
	}
	args = append(args, "--chdir", spec.WorkspaceGuest)
	return args, statePaths, cachePaths, nil
}

func appendVarOverlay(args []string, rootfs string, fsOps planFS) ([]string, error) {
	args = append(args, "--perms", "0755", "--tmpfs", "/var")
	varDir := filepath.Join(filepath.Clean(rootfs), "var")
	if fsOps.readDir == nil {
		return args, nil
	}
	entries, err := fsOps.readDir(varDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return args, nil
		}
		return nil, fmt.Errorf("process wall: list session image /var directory %s: %w. Try: re-pull the session image", varDir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if name == "tmp" {
			continue
		}
		src := filepath.Join(varDir, name)
		dst := "/var/" + name
		if e.Type()&os.ModeSymlink != 0 {
			target, rerr := fsOps.readlink(src)
			if rerr != nil {
				return nil, fmt.Errorf("process wall: read symlink %s: %w. Try: re-pull the session image", src, rerr)
			}
			args = append(args, "--symlink", target, dst)
			continue
		}
		args = append(args, "--ro-bind", src, dst)
	}
	return args, nil
}

func appendHomeSubMounts(args []string, spec Spec, guestRun, guestHome string) (outArgs, statePaths, cachePaths []string) {
	planned, statePaths, cachePaths := guestenv.PlanHomeSubMounts(spec.StateHost, spec.StateDirs, spec.CacheHost, spec.CacheDirs, guestHome)
	for _, hm := range planned {
		args = append(args, "--bind", hm.HostPath, hm.GuestPath)
	}
	if spec.KeepHost != "" && len(spec.KeepFiles) > 0 {
		statePaths = append(statePaths, spec.KeepHost)
		args = append(args, "--bind", spec.KeepHost, guestRun+"/keep")
	}
	return args, statePaths, cachePaths
}

func appendWorkspaceMounts(args []string, spec Spec, layout mountLayout, workRW []Mount, fsOps planFS) []string {
	switch {
	case layout.wsInsideHome:
		args = appendIntermediateDirs(args, layout.guestHome, spec.WorkspaceGuest)
		args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
		args = appendWorkMounts(args, "", "", workRW)
	case layout.wsInTmp:
		args = appendIntermediateDirs(args, layout.wsTmpBase, spec.WorkspaceGuest)
		args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
		args = appendWorkMounts(args, "", "", workRW)
	case layout.varOverlay && layout.wsTop == "/var":
		args = appendIntermediateDirs(args, "/var", spec.WorkspaceGuest)
		args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
		args = appendWorkMounts(args, "", "", workRW)
	case layout.wsTop == layout.homeTop && layout.homeParentTmpfs:
		args = appendIntermediateDirs(args, layout.homeTop, spec.WorkspaceGuest)
		args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
		args = appendWorkMounts(args, "", "", workRW)
	case spec.WorkspaceGuest == "/work" || strings.HasPrefix(spec.WorkspaceGuest, "/work/"):
		args = appendWorkMounts(args, spec.WorkspaceHost, spec.WorkspaceGuest, workRW)
	default:
		if rootfsHasTopDir(spec.Rootfs, layout.wsTop, fsOps) {
			if spec.WorkspaceGuest == layout.wsTop {
				args = append(args, "--bind", spec.WorkspaceHost, layout.wsTop)
			} else {
				args = append(args, "--perms", "0755", "--tmpfs", layout.wsTop)
				args = appendIntermediateDirs(args, layout.wsTop, spec.WorkspaceGuest)
				args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
				args = append(args, "--remount-ro", layout.wsTop)
			}
		} else {
			args = appendIntermediateDirs(args, "/", spec.WorkspaceGuest)
			args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
		}
		args = appendWorkMounts(args, "", "", workRW)
	}
	return args
}

// appendWorkMounts mounts /work workspace and extra /work/... binds. A
// workspace mounted directly at /work stays writable (never overlaid with a
// tmpfs scaffold or remounted read-only); a /work tmpfs scaffold is mounted
// and sealed read-only only when /work itself is a parent for child binds.
func appendWorkMounts(args []string, wsHost, wsGuest string, workRW []Mount) []string {
	if wsGuest == "/work" {
		args = append(args, "--bind", wsHost, "/work")
		for _, m := range workRW {
			args = append(args, "--bind", m.Source, m.Dest)
		}
		return args
	}
	if wsGuest == "" && len(workRW) == 0 {
		return args
	}
	args = append(args, "--perms", "0755", "--tmpfs", "/work")
	if wsGuest != "" {
		args = appendIntermediateDirs(args, "/work", wsGuest)
		args = append(args, "--bind", wsHost, wsGuest)
	}
	for _, m := range workRW {
		args = append(args, "--bind", m.Source, m.Dest)
	}
	return append(args, "--remount-ro", "/work")
}

// appendIntermediateDirs emits --perms 0755 --dir for every intermediate parent
// strictly between base and target so bwrap creates readable parent directories
// rather than inheriting a neighbouring --perms 0700.
func appendIntermediateDirs(args []string, base, target string) []string {
	baseClean := path.Clean(base)
	parent := path.Dir(path.Clean(target))
	if parent == baseClean || parent == "/" || parent == "." {
		return args
	}
	prefix := baseClean
	if prefix != "/" {
		prefix += "/"
	}
	rel, ok := strings.CutPrefix(parent, prefix)
	if !ok || rel == "" {
		return args
	}
	cur := baseClean
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" {
			continue
		}
		if cur == "/" {
			cur = "/" + seg
		} else {
			cur += "/" + seg
		}
		args = append(args, "--perms", "0755", "--dir", cur)
	}
	return args
}

// WorkspaceGuestPath returns the guest path under /work/ for a host workspace.
func WorkspaceGuestPath(hostWorkspace string) string {
	return wall.WorkspaceGuestPath(hostWorkspace)
}
