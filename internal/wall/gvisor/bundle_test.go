package gvisor

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestBuildBundlePlanAndPrepareBundle(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "repo")
	state := filepath.Join(tmp, "state")
	rootfs := filepath.Join(tmp, "img-rootfs")
	helper := filepath.Join(tmp, "bin", brand.HostBinary)
	for _, d := range []string{ws, rootfs, filepath.Dir(helper)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(helper, []byte("ELF"), 0o700); err != nil {
		t.Fatal(err)
	}

	bundleDir := filepath.Join(tmp, "bundle")
	plan, err := PrepareBundle(bundleDir, Spec{
		SessionID:      "gv01test",
		SessionDir:     tmp,
		HelperExe:      helper,
		Rootfs:         rootfs,
		WorkspaceHost:  ws,
		WorkspaceGuest: "/work/repo",
		StateHost:      state,
		StateDirs:      []string{".claude/projects"},
		ExtraRO:        []Mount{{Source: "/opt/tool", Dest: "/opt/agents/tool-0", ReadOnly: true}},
		ExtraEnv:       []string{brand.Env("GUEST_PROXY") + "=1"},
		HostUID:        1000,
		HostGID:        1000,
	})
	if err != nil {
		t.Fatalf("PrepareBundle: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(bundleDir, "config.json"))
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	// Spec 21.4: OCI bundle must have no hooks.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode config.json: %v", err)
	}
	if _, hasHooks := doc["hooks"]; hasHooks {
		t.Fatalf("config.json must not include OCI hooks:\n%s", string(raw))
	}

	cfg := plan.Config
	if !cfg.Root.ReadOnly || cfg.Root.Path != rootfs {
		t.Errorf("root = %+v, want readonly %s", cfg.Root, rootfs)
	}
	if _, serr := os.Stat(filepath.Join(bundleDir, "rootfs")); !errors.Is(serr, os.ErrNotExist) {
		t.Errorf("PrepareBundle should not create bundleDir/rootfs when Root.Path points to image rootfs (err=%v)", serr)
	}
	if !cfg.Process.NoNewPrivileges || cfg.Process.User.UID != 1000 || cfg.Process.User.GID != 1000 {
		t.Errorf("process = %+v, want uid/gid 1000 with NoNewPrivileges", cfg.Process)
	}
	if len(cfg.Process.Capabilities.Bounding) != 0 || len(cfg.Process.Capabilities.Effective) != 0 || len(cfg.Process.Capabilities.Permitted) != 0 {
		t.Errorf("capabilities must be empty: %+v", cfg.Process.Capabilities)
	}
	if len(cfg.Linux.UIDMappings) != 1 || cfg.Linux.UIDMappings[0] != (ociIDMapping{ContainerID: 1000, HostID: 1000, Size: 1}) {
		t.Errorf("uidMappings = %+v", cfg.Linux.UIDMappings)
	}
	if cfg.Linux.Seccomp == nil || len(cfg.Linux.Seccomp.Syscalls) < 4 {
		t.Errorf("seccomp missing expected defence-in-depth rules: %+v", cfg.Linux.Seccomp)
	}
	// Must not pass host Landlock env var to gVisor Sentry.
	for _, kv := range cfg.Process.Env {
		if strings.Contains(kv, "LANDLOCK") {
			t.Errorf("gVisor env must not set Landlock var: %q", kv)
		}
	}
	// Verify required mounts are present and sensitive host /etc paths are absent.
	mountByDest := map[string]ociMount{}
	for _, m := range cfg.Mounts {
		mountByDest[m.Destination] = m
	}
	for _, wantDest := range []string{"/proc", "/dev", "/dev/pts", "/etc/passwd", "/etc/resolv.conf", "/home/agent", "/home/agent/.claude/projects", "/work/repo", "/opt/agents/tool-0", plan.GuestHelper} {
		if _, ok := mountByDest[wantDest]; !ok {
			t.Errorf("missing expected OCI mount %q", wantDest)
		}
	}
	for _, forbidden := range []string{"/usr", "/bin", "/lib", "/lib64", "/etc", "/etc/shadow", "/etc/sudoers", "/etc/environment", "/etc/ssh"} {
		if _, ok := mountByDest[forbidden]; ok {
			t.Errorf("forbidden host mount leaked into bundle: %q", forbidden)
		}
	}
	if !slices.Contains(mountByDest["/opt/agents/tool-0"].Options, "ro") {
		t.Errorf("ExtraRO mount not read-only: %+v", mountByDest["/opt/agents/tool-0"])
	}
	if !slices.Contains(mountByDest["/work/repo"].Options, "rw") {
		t.Errorf("workspace mount not writable: %+v", mountByDest["/work/repo"])
	}
	// Synthetic /etc/passwd exists inside bundle/etc/.
	passwd, err := os.ReadFile(filepath.Join(bundleDir, "etc", "passwd"))
	if err != nil || !strings.Contains(string(passwd), "agent:x:1000:1000:") {
		t.Errorf("synthetic passwd = %q, %v", string(passwd), err)
	}
}

func TestValidateSpecRejectsUnsafeInputs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	rootfs := filepath.Join(home, "img-rootfs")
	if err := os.MkdirAll(rootfs, 0o700); err != nil {
		t.Fatal(err)
	}
	base := Spec{
		SessionID:      "s1",
		HelperExe:      "/usr/local/bin/helper",
		Rootfs:         rootfs,
		WorkspaceHost:  filepath.Join(home, "proj"),
		WorkspaceGuest: "/work/proj",
		StateHost:      filepath.Join(home, "state"),
	}
	cases := []struct {
		name string
		mod  func(*Spec)
	}{
		{"empty session id", func(s *Spec) { s.SessionID = "" }},
		{"relative helper", func(s *Spec) { s.HelperExe = "helper" }},
		{"missing rootfs", func(s *Spec) { s.Rootfs = "" }},
		{"nonexistent rootfs", func(s *Spec) { s.Rootfs = filepath.Join(home, "missing") }},
		{"host root as rootfs", func(s *Spec) { s.Rootfs = "/" }},
		{"host usr as rootfs", func(s *Spec) { s.Rootfs = "/usr" }},
		{"host usr in extra ro", func(s *Spec) { s.ExtraRO = []Mount{{Source: "/usr", Dest: "/usr", ReadOnly: true}} }},
		{"host etc in extra ro", func(s *Spec) { s.ExtraRO = []Mount{{Source: "/etc", Dest: "/etc", ReadOnly: true}} }},
		{"root workspace", func(s *Spec) { s.WorkspaceHost = "/" }},
		{"host home workspace", func(s *Spec) { s.WorkspaceHost = home }},
		{"escape guest workspace", func(s *Spec) { s.WorkspaceGuest = "/etc/foo" }},
		{"traversal guest workspace", func(s *Spec) { s.WorkspaceGuest = "/work/../etc" }},
		{"refused bashrc state dir", func(s *Spec) { s.StateDirs = []string{".bashrc"} }},
		{"refused claude settings state dir", func(s *Spec) { s.StateDirs = []string{".claude/settings.json"} }},
		{"traversal state dir", func(s *Spec) { s.StateDirs = []string{"../host"} }},
		{"relative extra mount", func(s *Spec) { s.ExtraRO = []Mount{{Source: "rel", Dest: "/opt/a"}} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			tc.mod(&s)
			if _, err := BuildBundlePlan("/tmp/b", s); err == nil {
				t.Fatalf("BuildBundlePlan unexpectedly accepted %s", tc.name)
			}
		})
	}
}
