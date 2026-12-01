package gvisor

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestBuildBundlePlanKeepMountAndRefusals(t *testing.T) {
	rootfs := t.TempDir()
	keepHost := filepath.Join(t.TempDir(), "state", "_keep")
	fsOps := bundleFS{
		homeDir: func() (string, error) { return "/home/dev", nil },
		getuid:  func() int { return 1000 },
		getgid:  func() int { return 1000 },
		stat:    defaultBundleFS.stat,
	}

	plan, err := buildBundlePlanWithFS("/tmp/bundle", Spec{
		SessionID:      "gvkeep1",
		SessionDir:     "/tmp/sess",
		HelperExe:      "/usr/local/bin/helper",
		Rootfs:         rootfs,
		WorkspaceHost:  "/tmp/work",
		WorkspaceGuest: "/work/app",
		StateHost:      "/tmp/sess/state",
		KeepHost:       keepHost,
		KeepFiles:      []string{".bash_history", ".gitconfig"},
	}, fsOps)
	if err != nil {
		t.Fatalf("buildBundlePlanWithFS: %v", err)
	}
	if !slices.Contains(plan.StatePaths, keepHost) {
		t.Fatalf("StatePaths = %v, want %q included", plan.StatePaths, keepHost)
	}
	wantDest := plan.GuestRunDir + "/keep"
	var sawKeep bool
	for _, m := range plan.Config.Mounts {
		if m.Destination == wantDest && m.Source == keepHost && slices.Contains(m.Options, "rw") {
			sawKeep = true
			break
		}
	}
	if !sawKeep {
		t.Fatalf("missing rw keep mount %q -> %q in %+v", keepHost, wantDest, plan.Config.Mounts)
	}

	// PrepareBundle creates the host keep directory on disk.
	bundleDir := filepath.Join(t.TempDir(), "bundle")
	if _, err := PrepareBundle(bundleDir, Spec{
		SessionID:      "gvkeep2",
		SessionDir:     filepath.Dir(bundleDir),
		HelperExe:      "/usr/local/bin/helper",
		Rootfs:         rootfs,
		WorkspaceHost:  "/tmp/work",
		WorkspaceGuest: "/work/app",
		StateHost:      filepath.Dir(keepHost),
		KeepHost:       keepHost,
		KeepFiles:      []string{".bash_history"},
	}); err != nil {
		t.Fatalf("PrepareBundle: %v", err)
	}
	if fi, err := os.Stat(keepHost); err != nil || !fi.IsDir() {
		t.Fatalf("PrepareBundle did not create keepHost %q: err=%v", keepHost, err)
	}

	for _, tc := range []struct {
		name string
		spec Spec
		want string
	}{
		{
			name: "refused-startup-file",
			spec: Spec{SessionID: "gv1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", KeepHost: keepHost, KeepFiles: []string{".bashrc"}},
			want: api.KeepRefusedCode,
		},
		{
			name: "refused-claude-settings",
			spec: Spec{SessionID: "gv1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", KeepHost: keepHost, KeepFiles: []string{".claude/settings.json"}},
			want: api.KeepRefusedCode,
		},
		{
			name: "relative-keep-host",
			spec: Spec{SessionID: "gv1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", KeepHost: "relative/_keep", KeepFiles: []string{".bash_history"}},
			want: "keep folder must be an absolute path",
		},
		{
			name: "forbidden-host-home",
			spec: Spec{SessionID: "gv1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", KeepHost: "/home/dev", KeepFiles: []string{".bash_history"}},
			want: "refusing to mount host folder",
		},
		{
			name: "forbidden-state-host-home",
			spec: Spec{SessionID: "gv1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", StateHost: "/home/dev", StateDirs: []string{".claude/projects"}},
			want: "refusing to mount host folder",
		},
		{
			name: "forbidden-cache-host-root",
			spec: Spec{SessionID: "gv1", HelperExe: "/usr/bin/h", Rootfs: rootfs, WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w", CacheHost: "/", CacheDirs: []string{".npm/_cacache"}},
			want: "refusing to mount host folder",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildBundlePlanWithFS("/tmp/bundle", tc.spec, fsOps); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}

	// Failing homeDir lookup must fail closed instead of dropping host-home checks.
	noHomeFS := fsOps
	noHomeFS.homeDir = func() (string, error) { return "", os.ErrNotExist }
	if _, err := buildBundlePlanWithFS("/tmp/bundle", Spec{
		SessionID: "gv1", HelperExe: "/usr/bin/h", Rootfs: rootfs,
		WorkspaceHost: "/tmp/w", WorkspaceGuest: "/work/w",
	}, noHomeFS); err == nil || !strings.Contains(err.Error(), "resolve host home") {
		t.Fatalf("buildBundlePlanWithFS with homeDir error = %v, want resolve host home error", err)
	}
}
