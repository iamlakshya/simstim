package process

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func syntheticEtcFiles(shareNet bool) []BindData {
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
			Data: []byte("root:x:0:0:root:/root:/bin/sh\nagent:x:1000:1000:agent:/home/agent:/bin/sh\n"),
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

func appendWritableMounts(args []string, spec Spec, guestRun string) (outArgs, statePaths, cachePaths []string) {
	args = append(args,
		"--tmpfs", "/tmp",
		"--tmpfs", "/var/tmp",
		"--tmpfs", "/run",
		"--perms", "0700", "--dir", guestRun,
		"--perms", "0700", "--tmpfs", GuestHome,
	)
	mounted := map[string]bool{}
	statePaths = make([]string, 0, len(spec.StateDirs))
	for _, rel := range spec.StateDirs {
		clean := filepath.Clean(rel)
		slash := filepath.ToSlash(clean)
		mounted[slash] = true
		hostPath := filepath.Join(spec.StateHost, clean)
		guestPath := GuestHome + "/" + slash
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
		guestPath := GuestHome + "/" + slash
		cachePaths = append(cachePaths, hostPath)
		args = append(args, "--bind", hostPath, guestPath)
	}
	if spec.KeepHost != "" && len(spec.KeepFiles) > 0 {
		statePaths = append(statePaths, spec.KeepHost)
		args = append(args, "--bind", spec.KeepHost, guestRun+"/keep")
	}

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
	if spec.WorkspaceGuest == "/work" && len(workRW) == 0 {
		args = append(args, "--bind", spec.WorkspaceHost, "/work")
	} else {
		args = append(args,
			"--perms", "0755", "--tmpfs", "/work",
			"--bind", spec.WorkspaceHost, spec.WorkspaceGuest,
		)
		for _, m := range workRW {
			args = append(args, "--bind", m.Source, m.Dest)
		}
		args = append(args, "--remount-ro", "/work")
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
	args = append(args, "--chdir", spec.WorkspaceGuest)
	return args, statePaths, cachePaths
}

func appendEnvArgs(args []string, spec Spec, guestRun, llJSON string) []string {
	guestPATH := spec.GuestPATH
	if guestPATH == "" {
		guestPATH = "/usr/local/bin:/usr/bin:/bin"
	}
	args = append(args,
		"--clearenv",
		"--setenv", "HOME", GuestHome,
		"--setenv", "USER", "agent",
		"--setenv", "LOGNAME", "agent",
		"--setenv", "LANG", "C.UTF-8",
		"--setenv", "PATH", guestPATH,
		"--setenv", brand.Env("GUEST_RUN_DIR"), guestRun,
		"--setenv", LandlockEnvVar(), llJSON,
	)
	for _, kv := range spec.ExtraEnv {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			args = append(args, "--setenv", k, v)
		}
	}
	return args
}

func buildLandlockConfig(spec Spec, guestRun string, fsOps planFS) LandlockConfig {
	rwDirs := make([]string, 0, 5+len(spec.ExtraRW))
	var rwFiles []string
	rwDirs = append(rwDirs,
		spec.WorkspaceGuest,
		GuestHome,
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
