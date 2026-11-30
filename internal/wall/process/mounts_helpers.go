package process

import (
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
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

func syntheticEtcFiles(shareNet bool, guestHome string) []BindData {
	resolv := []byte("# Direct DNS is disabled in this sandbox; use the HTTP proxy.\n")
	if shareNet {
		if b, err := os.ReadFile("/etc/resolv.conf"); err == nil && len(b) > 0 {
			resolv = b
		}
	}
	return []BindData{
		{
			Name: "etc-passwd",
			Dest: "/etc/passwd",
			Data: []byte("root:x:0:0:root:/root:/bin/sh\nagent:x:1000:1000:agent:" + guestHome + ":/bin/sh\n"),
		},
		{
			Name: "etc-group",
			Dest: "/etc/group",
			Data: []byte("root:x:0:\nagent:x:1000:\n"),
		},
		{
			Name: "etc-hosts",
			Dest: "/etc/hosts",
			Data: []byte("127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n"),
		},
		{
			Name: "etc-resolv.conf",
			Dest: "/etc/resolv.conf",
			Data: resolv,
		},
	}
}

func appendWritableMounts(args []string, spec Spec, guestRun, guestHome string, writableRoot bool, fsOps planFS) (outArgs, statePaths, cachePaths []string) {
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
		args = appendVarOverlay(args, spec.Rootfs, fsOps)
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

	args = appendWorkspaceMounts(args, spec, guestHome, homeTop, wsTop, wsTmpBase, wsInTmp, wsInsideHome, homeParentTmpfs, varOverlay, workRW, fsOps)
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
	return args, statePaths, cachePaths
}

func appendVarOverlay(args []string, rootfs string, fsOps planFS) []string {
	args = append(args, "--perms", "0755", "--tmpfs", "/var")
	varDir := filepath.Join(filepath.Clean(rootfs), "var")
	if fsOps.readDir == nil {
		return args
	}
	entries, err := fsOps.readDir(varDir)
	if err != nil {
		return args
	}
	for _, e := range entries {
		name := e.Name()
		if name == "tmp" {
			continue
		}
		src := filepath.Join(varDir, name)
		dst := "/var/" + name
		if e.Type()&os.ModeSymlink != 0 {
			if target, rerr := fsOps.readlink(src); rerr == nil {
				args = append(args, "--symlink", target, dst)
			}
			continue
		}
		args = append(args, "--ro-bind", src, dst)
	}
	return args
}

func appendHomeSubMounts(args []string, spec Spec, guestRun, guestHome string) (outArgs, statePaths, cachePaths []string) {
	mounted := map[string]bool{}
	statePaths = make([]string, 0, len(spec.StateDirs))
	for _, rel := range spec.StateDirs {
		clean := filepath.Clean(rel)
		slash := filepath.ToSlash(clean)
		mounted[slash] = true
		hostPath := filepath.Join(spec.StateHost, clean)
		guestPath := guestHome + "/" + slash
		statePaths = append(statePaths, hostPath)
		args = append(args, "--bind", hostPath, guestPath)
	}
	cachePaths = make([]string, 0, len(spec.CacheDirs))
	for _, rel := range sandbox.SortMountOrder(spec.CacheDirs) {
		clean := filepath.Clean(rel)
		slash := filepath.ToSlash(clean)
		if mounted[slash] {
			continue
		}
		mounted[slash] = true
		hostPath := filepath.Join(spec.CacheHost, clean)
		guestPath := guestHome + "/" + slash
		cachePaths = append(cachePaths, hostPath)
		args = append(args, "--bind", hostPath, guestPath)
	}
	if spec.KeepHost != "" && len(spec.KeepFiles) > 0 {
		statePaths = append(statePaths, spec.KeepHost)
		args = append(args, "--bind", spec.KeepHost, guestRun+"/keep")
	}
	return args, statePaths, cachePaths
}

func appendWorkspaceMounts(args []string, spec Spec, guestHome, homeTop, wsTop, wsTmpBase string, wsInTmp, wsInsideHome, homeParentTmpfs, varOverlay bool, workRW []Mount, fsOps planFS) []string {
	switch {
	case wsInsideHome:
		args = appendIntermediateDirs(args, guestHome, spec.WorkspaceGuest)
		args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
		args = appendWorkExtraMounts(args, workRW)
	case wsInTmp:
		args = appendIntermediateDirs(args, wsTmpBase, spec.WorkspaceGuest)
		args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
		args = appendWorkExtraMounts(args, workRW)
	case varOverlay && wsTop == "/var":
		args = appendIntermediateDirs(args, "/var", spec.WorkspaceGuest)
		args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
		args = appendWorkExtraMounts(args, workRW)
	case wsTop == homeTop && homeParentTmpfs:
		args = appendIntermediateDirs(args, homeTop, spec.WorkspaceGuest)
		args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
		args = appendWorkExtraMounts(args, workRW)
	case spec.WorkspaceGuest == "/work" || strings.HasPrefix(spec.WorkspaceGuest, "/work/"):
		if spec.WorkspaceGuest == "/work" && len(workRW) == 0 {
			args = append(args, "--bind", spec.WorkspaceHost, "/work")
		} else {
			args = append(args, "--perms", "0755", "--tmpfs", "/work")
			args = appendIntermediateDirs(args, "/work", spec.WorkspaceGuest)
			args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
			for _, m := range workRW {
				args = append(args, "--bind", m.Source, m.Dest)
			}
			args = append(args, "--remount-ro", "/work")
		}
	default:
		if rootfsHasTopDir(spec.Rootfs, wsTop, fsOps) {
			if spec.WorkspaceGuest == wsTop {
				args = append(args, "--bind", spec.WorkspaceHost, wsTop)
			} else {
				args = append(args, "--perms", "0755", "--tmpfs", wsTop)
				args = appendIntermediateDirs(args, wsTop, spec.WorkspaceGuest)
				args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
				args = append(args, "--remount-ro", wsTop)
			}
		} else {
			args = appendIntermediateDirs(args, "/", spec.WorkspaceGuest)
			args = append(args, "--bind", spec.WorkspaceHost, spec.WorkspaceGuest)
		}
		args = appendWorkExtraMounts(args, workRW)
	}
	return args
}

func appendWorkExtraMounts(args []string, workRW []Mount) []string {
	if len(workRW) == 0 {
		return args
	}
	args = append(args, "--perms", "0755", "--tmpfs", "/work")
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

func appendEnvArgs(args []string, spec Spec, guestRun, guestHome, llJSON string) []string {
	guestPATH := spec.GuestPATH
	if guestPATH == "" {
		guestPATH = "/usr/local/bin:/usr/bin:/bin"
	}
	args = append(args,
		"--clearenv",
		"--setenv", "HOME", guestHome,
		"--setenv", "USER", "agent",
		"--setenv", "LOGNAME", "agent",
		"--setenv", "LANG", "C.UTF-8",
		"--setenv", "PATH", guestPATH,
		"--setenv", brand.Env("GUEST_RUN_DIR"), guestRun,
		"--setenv", brand.Env("GUEST_ISOLATED_PIDNS"), "1",
		"--setenv", LandlockEnvVar(), llJSON,
	)
	for _, kv := range spec.ExtraEnv {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			args = append(args, "--setenv", k, v)
		}
	}
	return args
}

func buildLandlockConfig(spec Spec, guestRun, guestHome string, fsOps planFS) LandlockConfig {
	rwDirs := make([]string, 0, 5+len(spec.ExtraRW))
	var rwFiles []string
	rwDirs = append(rwDirs,
		spec.WorkspaceGuest,
		guestHome,
		"/tmp",
		"/var/tmp",
		guestRun,
	)
	for _, m := range spec.ExtraRW {
		if fi, err := fsOps.stat(m.Source); err == nil && !fi.IsDir() {
			rwFiles = append(rwFiles, m.Dest)
			continue
		}
		rwDirs = append(rwDirs, m.Dest)
	}
	return LandlockConfig{
		// The mount namespace mounts the session image read-only at / and hides
		// host home, host runtime sockets, host /usr and foreign sessions.
		// Allowing read-only on "/" permits directory listings and reading the
		// image and mounted agent trees while blocking every write outside
		// rwDirs and /dev/{pts,shm,null,...}.
		RODirs:  []string{"/"},
		RWDirs:  rwDirs,
		RWFiles: rwFiles,
	}
}

// WorkspaceGuestPath returns the guest path under /work/ for a host workspace.
func WorkspaceGuestPath(hostWorkspace string) string {
	base := filepath.Base(filepath.Clean(hostWorkspace))
	var sb strings.Builder
	for _, r := range base {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			sb.WriteRune(r)
		default:
			sb.WriteRune('_')
		}
	}
	clean := strings.TrimLeft(sb.String(), ".")
	if clean == "" {
		clean = "workspace"
	}
	return "/work/" + clean
}
