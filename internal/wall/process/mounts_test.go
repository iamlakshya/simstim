package process

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type planFileInfo struct {
	name string
	mode fs.FileMode
}

func (f planFileInfo) Name() string       { return f.name }
func (f planFileInfo) Size() int64        { return 0 }
func (f planFileInfo) Mode() fs.FileMode  { return f.mode }
func (f planFileInfo) ModTime() time.Time { return time.Time{} }
func (f planFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f planFileInfo) Sys() any           { return nil }

func fakeFS(home string, dirs, files []string) planFS {
	dirSet := map[string]bool{}
	for _, d := range dirs {
		dirSet[d] = true
	}
	fileSet := map[string]bool{}
	for _, f := range files {
		fileSet[f] = true
	}
	return planFS{
		lstat: func(p string) (fs.FileInfo, error) {
			if dirSet[p] {
				return planFileInfo{name: filepath.Base(p), mode: os.ModeDir | 0o555}, nil
			}
			if fileSet[p] {
				return planFileInfo{name: filepath.Base(p), mode: 0o444}, nil
			}
			return nil, os.ErrNotExist
		},
		stat: func(p string) (fs.FileInfo, error) {
			if dirSet[p] {
				return planFileInfo{name: filepath.Base(p), mode: os.ModeDir | 0o555}, nil
			}
			if fileSet[p] {
				return planFileInfo{name: filepath.Base(p), mode: 0o444}, nil
			}
			return nil, os.ErrNotExist
		},
		readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
		readlink: func(string) (string, error) { return "", os.ErrNotExist },
		lookPath: func(name string) (string, error) {
			if name == "bwrap" {
				return "/usr/bin/bwrap", nil
			}
			return "", os.ErrNotExist
		},
		homeDir: func() (string, error) { return home, nil },
	}
}

func TestBuildPlanUsesSessionRootfsNeverHostUsr(t *testing.T) {
	rootfs := "/home/dev/.local/share/tool/images/deadbeef/rootfs"
	fsOps := fakeFS(
		"/home/dev",
		[]string{rootfs},
		[]string{"/home/dev/.local/share/tool/bin/v1/helper"},
	)

	plan, err := buildPlanWithFS(Spec{
		SessionID:      "sess1234",
		HelperExe:      "/home/dev/.local/share/tool/bin/v1/helper",
		Rootfs:         rootfs,
		WorkspaceHost:  "/home/dev/src/app",
		WorkspaceGuest: "/work/app",
		StateHost:      "/home/dev/.local/state/tool/sessions/sess1234/state",
		StateDirs:      []string{".claude/projects"},
		CacheHost:      "/home/dev/.local/state/tool/sessions/sess1234/caches",
		CacheDirs:      []string{".npm/_cacache", ".local/share/pnpm/store", ".claude/projects"},
		ExtraRO:        []Mount{{Source: "/home/dev/.local/share/claude", Dest: "/opt/agents/install-0", ReadOnly: true}},
		ExtraRW:        []Mount{{Source: "/home/dev/src/other", Dest: "/work/other", ReadOnly: false}},
		DisableUserNS:  true,
	}, fsOps)
	if err != nil {
		t.Fatalf("buildPlanWithFS: %v", err)
	}

	joined := strings.Join(plan.Args, " ")
	for _, want := range []string{
		"--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-uts", "--unshare-net",
		"--uid 1000 --gid 1000", "--cap-drop ALL", "--die-with-parent", "--new-session", "--disable-userns",
		"--ro-bind " + rootfs + " /",
		"--proc /proc --dev /dev",
		"--ro-bind-data 5 /etc/passwd", "--ro-bind-data 6 /etc/group", "--ro-bind-data 7 /etc/hosts", "--ro-bind-data 8 /etc/resolv.conf",
		"--ro-bind /home/dev/.local/share/tool/bin/v1/helper /opt/",
		"--perms 0755 --tmpfs /opt/agents --ro-bind /home/dev/.local/share/claude /opt/agents/install-0 --remount-ro /opt/agents",
		"--tmpfs /tmp", "--tmpfs /var/tmp", "--perms 0700 --tmpfs /home/agent",
		"--bind /home/dev/.local/state/tool/sessions/sess1234/state/.claude/projects /home/agent/.claude/projects",
		"--bind /home/dev/.local/state/tool/sessions/sess1234/caches/.npm/_cacache /home/agent/.npm/_cacache",
		"--bind /home/dev/.local/state/tool/sessions/sess1234/caches/.local/share/pnpm/store /home/agent/.local/share/pnpm/store",
		"--perms 0755 --tmpfs /work --bind /home/dev/src/app /work/app --bind /home/dev/src/other /work/other --remount-ro /work",
		"--chdir /work/app",
		"--clearenv", "--setenv HOME /home/agent", "--setenv USER agent",
		"--seccomp 4", "wall-init",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("bwrap args missing %q\nfull args: %s", want, joined)
		}
	}
	if len(plan.CachePaths) != 2 {
		t.Fatalf("len(plan.CachePaths) = %d (%v), want 2 (duplicate StateDir skipped)", len(plan.CachePaths), plan.CachePaths)
	}
	// Host system trees and host /etc files must NEVER be bind-mounted.
	for _, forbidden := range []string{
		"--ro-bind /usr /usr", "--ro-bind /bin", "--ro-bind /lib", "--ro-bind /etc/",
		"/etc/environment", "/etc/shadow", "/caches/.claude/projects",
	} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("bwrap args leaked %q\nfull args: %s", forbidden, joined)
		}
	}
	if !slices.Contains(plan.Landlock.RODirs, "/") {
		t.Errorf("Landlock RODirs = %v, want /", plan.Landlock.RODirs)
	}
	for _, rw := range []string{"/work/app", "/work/other", "/home/agent", "/tmp", "/var/tmp", plan.GuestRunDir} {
		if !slices.Contains(plan.Landlock.RWDirs, rw) {
			t.Errorf("Landlock RWDirs = %v, missing %q", plan.Landlock.RWDirs, rw)
		}
	}

	// ShareNet omits --unshare-net.
	sharePlan, err := buildPlanWithFS(Spec{
		SessionID:      "sess1234",
		HelperExe:      "/usr/local/bin/helper",
		Rootfs:         rootfs,
		WorkspaceHost:  "/tmp/work",
		WorkspaceGuest: "/work/work",
		ShareNet:       true,
	}, fsOps)
	if err != nil {
		t.Fatalf("ShareNet plan: %v", err)
	}
	if slices.Contains(sharePlan.Args, "--unshare-net") {
		t.Errorf("ShareNet plan unexpectedly included --unshare-net")
	}

	// Custom /opt/... ExtraRO and /mnt/... ExtraRW mount cleanly via remount-ro tmpfs parents.
	optMntPlan, err := buildPlanWithFS(Spec{
		SessionID:      "sess1234",
		HelperExe:      "/usr/local/bin/helper",
		Rootfs:         rootfs,
		WorkspaceHost:  "/tmp/work",
		WorkspaceGuest: "/work/work",
		ExtraRO:        []Mount{{Source: "/opt/node", Dest: "/opt/tools/node", ReadOnly: true}},
		ExtraRW:        []Mount{{Source: "/tmp/fixture.json", Dest: "/mnt/fixture.json"}},
	}, fsOps)
	if err != nil {
		t.Fatalf("buildPlanWithFS(/opt/tools + /mnt): %v", err)
	}
	joinedOptMnt := strings.Join(optMntPlan.Args, " ")
	for _, want := range []string{
		"--tmpfs /opt",
		"--ro-bind /opt/node /opt/tools/node",
		"--remount-ro /opt",
		"--tmpfs /mnt",
		"--bind /tmp/fixture.json /mnt/fixture.json",
		"--remount-ro /mnt",
	} {
		if !strings.Contains(joinedOptMnt, want) {
			t.Errorf("optMntPlan missing %q:\n%s", want, joinedOptMnt)
		}
	}

	// Validation rejections: missing/forbidden rootfs, host folders in ExtraRO/ExtraRW, unsafe paths.
	badCases := []struct {
		name string
		spec Spec
	}{
		{
			name: "missing-rootfs",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w"},
		},
		{
			name: "nonexistent-rootfs",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: "/nonexistent/rootfs", WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w"},
		},
		{
			name: "host-root-as-rootfs",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: "/", WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w"},
		},
		{
			name: "host-usr-as-rootfs",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: "/usr", WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w"},
		},
		{
			name: "host-usr-in-extra-ro",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", ExtraRO: []Mount{{Source: "/usr", Dest: "/usr", ReadOnly: true}}},
		},
		{
			name: "host-etc-in-extra-ro",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", ExtraRO: []Mount{{Source: "/etc", Dest: "/etc", ReadOnly: true}}},
		},
		{
			name: "host-home-workspace",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/home/dev", WorkspaceGuest: "/work/dev"},
		},
		{
			name: "root-workspace",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/", WorkspaceGuest: "/work/root"},
		},
		{
			name: "state-traversal",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", StateHost: "/tmp/st", StateDirs: []string{"../etc"}},
		},
		{
			name: "state-bashrc-refused",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", StateHost: "/tmp/st", StateDirs: []string{".bashrc"}},
		},
		{
			name: "state-claude-settings-refused",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", StateHost: "/tmp/st", StateDirs: []string{".claude/settings.json"}},
		},
		{
			name: "cache-cargo-bin-refused",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", CacheHost: "/tmp/ca", CacheDirs: []string{".cargo/bin"}},
		},
		{
			name: "cache-cargo-parent-refused",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", CacheHost: "/tmp/ca", CacheDirs: []string{".cargo"}},
		},
		{
			name: "cache-bashrc-refused",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", CacheHost: "/tmp/ca", CacheDirs: []string{".bashrc"}},
		},
		{
			name: "cache-missing-host-dir",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", CacheDirs: []string{".npm/_cacache"}},
		},
		{
			name: "keep-host-forbidden-home",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", KeepHost: "/home/dev", KeepFiles: []string{".bash_history"}},
		},
		{
			name: "keep-host-forbidden-etc",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", KeepHost: "/etc", KeepFiles: []string{".bash_history"}},
		},
		{
			name: "state-host-forbidden-home",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", StateHost: "/home/dev", StateDirs: []string{".claude/projects"}},
		},
		{
			name: "cache-host-forbidden-root",
			spec: Spec{SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", CacheHost: "/", CacheDirs: []string{".npm/_cacache"}},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildPlanWithFS(tc.spec, fsOps); err == nil {
				t.Fatalf("buildPlanWithFS(%s) succeeded, want error", tc.name)
			}
		})
	}

	// Failing homeDir resolution must fail closed rather than silently disabling host-home checks.
	noHomeFS := fsOps
	noHomeFS.homeDir = func() (string, error) { return "", fs.ErrNotExist }
	if _, err := buildPlanWithFS(Spec{
		SessionID: "s1", HelperExe: "/usr/bin/h", Rootfs: rootfs,
		WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w",
	}, noHomeFS); err == nil || !strings.Contains(err.Error(), "resolve host home") {
		t.Fatalf("buildPlanWithFS with homeDir error = %v, want resolve host home error", err)
	}
}

func TestWorkspaceGuestPath(t *testing.T) {
	if got := WorkspaceGuestPath("/tmp/my repo!"); got != "/work/my_repo_" {
		t.Fatalf("WorkspaceGuestPath = %q, want /work/my_repo_", got)
	}
	if got := WorkspaceGuestPath("/tmp/..."); got != "/work/workspace" {
		t.Fatalf("WorkspaceGuestPath dots = %q, want /work/workspace", got)
	}
}

func TestBuildPlanDirectWorkWorkspaceWithExtraRWStaysWritable(t *testing.T) {
	rootfs := "/home/user/.local/share/tool/images/deadbeef/rootfs"
	fsOps := fakeFS("/home/user", []string{rootfs}, []string{"/usr/bin/helper"})
	plan, err := buildPlanWithFS(Spec{
		SessionID:      "workdirect",
		HelperExe:      "/usr/bin/helper",
		Rootfs:         rootfs,
		WorkspaceHost:  "/tmp/ws",
		WorkspaceGuest: "/work",
		ExtraRW:        []Mount{{Source: "/tmp/extra", Dest: "/work/extra"}},
	}, fsOps)
	if err != nil {
		t.Fatalf("buildPlanWithFS: %v", err)
	}
	joined := strings.Join(plan.Args, " ")
	if !strings.Contains(joined, "--bind /tmp/ws /work --bind /tmp/extra /work/extra") {
		t.Fatalf("direct /work with ExtraRW missing expected binds:\n%s", joined)
	}
	if strings.Contains(joined, "--remount-ro /work") {
		t.Fatalf("direct /work workspace was remounted read-only:\n%s", joined)
	}
	if strings.Contains(joined, "--tmpfs /work") {
		t.Fatalf("direct /work workspace unexpectedly mounted a /work tmpfs scaffold:\n%s", joined)
	}
}

type fakeDirEntry struct {
	name string
	mode fs.FileMode
}

func (e fakeDirEntry) Name() string      { return e.name }
func (e fakeDirEntry) IsDir() bool       { return e.mode.IsDir() }
func (e fakeDirEntry) Type() fs.FileMode { return e.mode.Type() }
func (e fakeDirEntry) Info() (fs.FileInfo, error) {
	return planFileInfo(e), nil
}

func TestBuildPlanVarOverlayPropagatesReadDirAndReadlinkErrors(t *testing.T) {
	rootfs := "/home/dev/.local/share/tool/images/deadbeef/rootfs"
	spec := Spec{
		SessionID:      "varerr",
		HelperExe:      "/usr/bin/helper",
		Rootfs:         rootfs,
		WorkspaceHost:  "/tmp/ws",
		WorkspaceGuest: "/var/src/app",
	}

	t.Run("readDir permission error", func(t *testing.T) {
		fsOps := fakeFS("/home/dev", []string{rootfs}, []string{"/usr/bin/helper"})
		fsOps.readDir = func(dir string) ([]os.DirEntry, error) {
			if dir == filepath.Join(rootfs, "var") {
				return nil, fs.ErrPermission
			}
			return nil, os.ErrNotExist
		}
		if _, err := buildPlanWithFS(spec, fsOps); !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("buildPlanWithFS readDir error = %v, want %v", err, fs.ErrPermission)
		}
	})

	t.Run("readlink I/O error", func(t *testing.T) {
		ioErr := errors.New("input/output error")
		fsOps := fakeFS("/home/dev", []string{rootfs}, []string{"/usr/bin/helper"})
		fsOps.readDir = func(dir string) ([]os.DirEntry, error) {
			if dir == filepath.Join(rootfs, "var") {
				return []os.DirEntry{fakeDirEntry{name: "run", mode: os.ModeSymlink}}, nil
			}
			return nil, os.ErrNotExist
		}
		fsOps.readlink = func(p string) (string, error) {
			if p == filepath.Join(rootfs, "var", "run") {
				return "", ioErr
			}
			return "", os.ErrNotExist
		}
		if _, err := buildPlanWithFS(spec, fsOps); !errors.Is(err, ioErr) {
			t.Fatalf("buildPlanWithFS readlink error = %v, want %v", err, ioErr)
		}
	})
}

func TestBuildPlanShareNetUsesInjectedReadFileForResolvConf(t *testing.T) {
	rootfs := "/home/dev/.local/share/tool/images/deadbeef/rootfs"
	fsOps := fakeFS("/home/dev", []string{rootfs}, []string{"/usr/bin/helper"})
	wantResolv := "nameserver 203.0.113.53\n"
	fsOps.readFile = func(p string) ([]byte, error) {
		if p == "/etc/resolv.conf" {
			return []byte(wantResolv), nil
		}
		return nil, os.ErrNotExist
	}
	plan, err := buildPlanWithFS(Spec{
		SessionID:      "resolvtest",
		HelperExe:      "/usr/bin/helper",
		Rootfs:         rootfs,
		WorkspaceHost:  "/tmp/ws",
		WorkspaceGuest: "/work/ws",
		ShareNet:       true,
	}, fsOps)
	if err != nil {
		t.Fatalf("buildPlanWithFS: %v", err)
	}
	found := false
	for _, bd := range plan.BindData {
		if bd.Dest == "/etc/resolv.conf" {
			found = true
			if string(bd.Data) != wantResolv {
				t.Fatalf("/etc/resolv.conf = %q, want injected %q", bd.Data, wantResolv)
			}
		}
	}
	if !found {
		t.Fatal("plan missing /etc/resolv.conf BindData")
	}
}
