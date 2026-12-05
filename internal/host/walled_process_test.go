package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

func TestMapPinnedAgentMountsNeverTouchesHostHomeOrPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))

	// Plant hostile binaries in ~/.local/bin and ~/.local/share/claude on host PATH.
	localBin := filepath.Join(home, ".local", "bin")
	shareDir := filepath.Join(home, ".local", "share", "claude", "versions")
	for _, d := range []string{localBin, shareDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	hostFake := filepath.Join(localBin, "claude")
	if err := os.WriteFile(hostFake, []byte("#!/bin/sh\necho HOSTILE-LOCAL-CLAUDE\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", localBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Verified pinned artefacts live strictly under XDG_DATA_HOME/.../artefacts/.
	artBin := paths.ArtefactFile(strings.Repeat("1", 64))
	npmDir := filepath.Join(paths.ArtefactAgentDir("gemini", strings.Repeat("2", 64)), "package")
	npmWrap := filepath.Join(paths.ArtefactAgentDir("gemini", strings.Repeat("2", 64)), "bin", "gemini")

	primary := PinnedAgent{
		Kind:       "claude",
		Version:    "2.1.326",
		Format:     agents.ReleaseBinary,
		BinaryName: "claude",
		SHA256:     strings.Repeat("1", 64),
		BinaryPath: artBin,
	}
	cached := []PinnedAgent{
		primary,
		{
			Kind:       "gemini",
			Version:    "0.71.1",
			Format:     agents.ReleaseNPM,
			BinaryName: "gemini",
			SHA256:     strings.Repeat("2", 64),
			BinaryPath: npmWrap,
			PackageDir: npmDir,
			EntryRel:   "bundle/gemini.js",
		},
	}

	guestArg0, mounts, pathDirs := mapPinnedAgentMounts(primary, cached)
	if guestArg0 != "/opt/agents/bin/claude" {
		t.Fatalf("guestArg0 = %q, want /opt/agents/bin/claude", guestArg0)
	}
	if !slices.Equal(pathDirs, []string{"/opt/agents/bin"}) {
		t.Fatalf("pathDirs = %v, want [/opt/agents/bin]", pathDirs)
	}
	var sawClaude, sawGeminiPkg, sawGeminiBin bool
	for _, m := range mounts {
		if !m.ReadOnly {
			t.Errorf("mount %+v is not read-only", m)
		}
		if strings.Contains(m.Source, ".local/bin") || strings.Contains(m.Source, ".local/share/claude") {
			t.Fatalf("walled mount leaked host install path: %+v", m)
		}
		switch m.Dest {
		case "/opt/agents/bin/claude":
			sawClaude = m.Source == filepath.Clean(artBin)
		case "/opt/agents/pkg/gemini":
			sawGeminiPkg = m.Source == filepath.Clean(npmDir)
		case "/opt/agents/bin/gemini":
			sawGeminiBin = m.Source == filepath.Clean(npmWrap)
		}
	}
	if !sawClaude || !sawGeminiPkg || !sawGeminiBin {
		t.Fatalf("mounts = %+v, want claude bin, gemini pkg and gemini bin", mounts)
	}
}

func TestResolveWalledCommandIgnoresHostLocalBinAndUsesPinnedCache(t *testing.T) {
	home := setupArtefactTestEnv(t)

	// Put a fake hostile claude in ~/.local/bin on PATH.
	localBin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(localBin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localBin, "claude"), []byte("#!/bin/sh\necho HOSTILE\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", localBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	origEnsure := ensurePinnedAgent
	origCached := cachedPinnedAgents
	t.Cleanup(func() {
		ensurePinnedAgent = origEnsure
		cachedPinnedAgents = origCached
	})

	fakeCachedBin := filepath.Join(paths.ArtefactsSHA256Dir(), strings.Repeat("a", 64))
	ensurePinnedAgent = func(_ context.Context, ag agents.Agent, _ string) (PinnedAgent, error) {
		return PinnedAgent{
			Kind:       ag.Kind,
			Version:    "test",
			Format:     agents.ReleaseBinary,
			BinaryName: "claude",
			SHA256:     strings.Repeat("a", 64),
			BinaryPath: fakeCachedBin,
		}, nil
	}
	cachedPinnedAgents = func(string) []PinnedAgent { return nil }

	// Build a minimal image rootfs containing only /usr/bin/in-image-tool (not host binaries).
	rootfsDir := filepath.Join(home, "rootfs")
	if err := os.MkdirAll(filepath.Join(rootfsDir, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootfsDir, "usr", "bin", "in-image-tool"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	claude, ok := agents.Find("claude")
	if !ok {
		t.Fatal("claude missing")
	}
	const testImg = "docker.io/library/buildpack-deps:trixie-scm"
	g0, mounts, pathDirs, err := resolveWalledCommandContext(context.Background(), NewArgs{Agent: "claude"}, claude, true, "claude", "/work/app", rootfsDir, testImg)
	if err != nil {
		t.Fatalf("resolveWalledCommandContext(claude): %v", err)
	}
	if g0 != "/opt/agents/bin/claude" || !slices.Equal(pathDirs, []string{"/opt/agents/bin"}) {
		t.Fatalf("got (%q, %v), want (/opt/agents/bin/claude, [/opt/agents/bin])", g0, pathDirs)
	}
	if len(mounts) != 1 || mounts[0].Source != fakeCachedBin || !mounts[0].ReadOnly {
		t.Fatalf("mounts = %+v, want only verified cached binary %s", mounts, fakeCachedBin)
	}

	// Custom command in the session image resolves inside rootfs.
	if imgBin, _, _, err := resolveWalledCommandContext(context.Background(), NewArgs{Argv: []string{"in-image-tool"}}, agents.Agent{}, false, "in-image-tool", "/work/app", rootfsDir, testImg); err != nil || imgBin != "/usr/bin/in-image-tool" {
		t.Fatalf("resolveWalledCommandContext(in-image-tool) = (%q, %v), want (/usr/bin/in-image-tool, nil)", imgBin, err)
	}
	// Custom command pointing into ~/.local/bin must be refused (never mounted) and name the image.
	if _, _, _, err := resolveWalledCommandContext(context.Background(), NewArgs{Argv: []string{filepath.Join(localBin, "claude")}}, agents.Agent{}, false, filepath.Join(localBin, "claude"), "/work/app", rootfsDir, testImg); err == nil {
		t.Fatal("custom command under ~/.local/bin unexpectedly succeeded")
	} else if !strings.Contains(err.Error(), testImg) || strings.Contains(err.Error(), "on this host") {
		t.Errorf("path-not-in-image err = %q, want image %q and no 'on this host'", err.Error(), testImg)
	}
	// Custom command by name found ONLY in ~/.local/bin or host /usr/bin must be refused and name the image.
	if _, _, _, err := resolveWalledCommandContext(context.Background(), NewArgs{Argv: []string{"host-only-tool-xyz"}}, agents.Agent{}, false, "host-only-tool-xyz", "/work/app", rootfsDir, testImg); err == nil {
		t.Fatal("host-only custom command unexpectedly succeeded")
	} else if !strings.Contains(err.Error(), "host-only-tool-xyz is not in the session's image "+testImg) || strings.Contains(err.Error(), "on this host") {
		t.Errorf("bare-not-in-image err = %q, want image %q and no 'on this host'", err.Error(), testImg)
	}

	// Joining a running sandbox resolves mounted pinned agents and refuses unmounted ones.
	primary := &Manifest{
		ID:   "prim1111",
		Name: "app",
		Wall: &WallRecord{
			Level:   "process",
			Driver:  "process",
			ExtraRO: mounts,
		},
	}
	argv, _, _, _, _, _, _, err := mapJoinedAgentArgv(primary, NewArgs{Agent: "claude"})
	if err != nil || argv[0] != "/opt/agents/bin/claude" {
		t.Fatalf("mapJoinedAgentArgv(mounted claude) = (%v, %v)", argv, err)
	}
	_, _, _, _, _, _, _, err = mapJoinedAgentArgv(primary, NewArgs{Agent: "codex"})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "agent_not_in_sandbox" {
		t.Fatalf("mapJoinedAgentArgv(unmounted codex) = %#v, want agent_not_in_sandbox", err)
	}
	_ = runtime.GOARCH
}

func TestPrepareProcessWorkspaceRedirectsHomeAndRoot(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	for _, raw := range []string{"", "~", tmp, "/"} {
		wsHost, wsGuest, _, _, err := prepareProcessWorkspace(NewArgs{Cwd: raw}, "sess1234", "")
		if err != nil {
			t.Fatalf("prepareProcessWorkspace(%q): %v", raw, err)
		}
		if wsGuest != "/work/scratch" {
			t.Fatalf("wsGuest(%q) = %q, want /work/scratch", raw, wsGuest)
		}
		if wsHost == tmp || wsHost == "/" {
			t.Fatalf("wsHost(%q) = %q must not be host home or /", raw, wsHost)
		}
	}

	proj := filepath.Join(tmp, "my-project")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	wsHost, wsGuest, _, _, err := prepareProcessWorkspace(NewArgs{Cwd: proj}, "sess1234", "")
	if err != nil {
		t.Fatalf("prepareProcessWorkspace(proj): %v", err)
	}
	if wsHost != proj || wsGuest != "/work/my-project" {
		t.Fatalf("got (%q, %q), want (%q, /work/my-project)", wsHost, wsGuest, proj)
	}
}

func TestProcessWalledEnvAndProbeFailure(t *testing.T) {
	t.Setenv("SUPER_SECRET_HOST_VAR", "never-leak")
	ag, _ := agents.Find("claude")
	env, term := processWalledEnv(NewArgs{Term: "xterm-256color"}, "sess9999", "", []string{"/opt/agents/bin"}, ag, false)
	if term != "xterm-256color" {
		t.Fatalf("term = %q", term)
	}
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"HOME=" + process.GuestHome,
		"USER=agent",
		"LOGNAME=agent",
		"LANG=C.UTF-8",
		"HTTP_PROXY=" + process.GuestProxyURL,
		"HTTPS_PROXY=" + process.GuestProxyURL,
		"NODE_USE_ENV_PROXY=1",
		"npm_config_proxy=" + process.GuestProxyURL,
		"npm_config_https_proxy=" + process.GuestProxyURL,
		"CARGO_HTTP_PROXY=" + process.GuestProxyURL,
		"PATH=/opt/agents/bin:/usr/local/bin:/usr/bin:/bin",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("env missing %q\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "SUPER_SECRET_HOST_VAR") {
		t.Fatalf("env leaked host variable:\n%s", joined)
	}

	orig := probeProcessWall
	t.Cleanup(func() { probeProcessWall = orig })
	probeProcessWall = func(context.Context) (bool, string, string, string) {
		return false, "", "bubblewrap is missing", "sudo apt install bubblewrap"
	}
	_, err := newProcessWalled(context.Background(), NewArgs{Wall: "process"})
	if err == nil {
		t.Fatal("newProcessWalled succeeded when probe failed")
	}
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "wall_setup" || pe.Hint == "" {
		t.Fatalf("err = %#v, want proto.Error{Code:wall_setup, Hint:...}", err)
	}
}

func TestPrepareProcessWorkspaceNoLeakOnInvalidGuestPath(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	privID := "noleak-priv"
	if _, _, _, _, err := prepareProcessWorkspace(NewArgs{
		Cwd:            "",
		WorkspaceGuest: "relative/bad",
	}, privID, process.GuestHome); err == nil {
		t.Fatal("expected error for invalid WorkspaceGuest on private workspace")
	}
	if _, err := os.Stat(paths.WorkDir(privID)); !os.IsNotExist(err) {
		t.Fatalf("private WorkDir leaked after error: stat err = %v", err)
	}

	repo := initWorktreeTestRepo(t)
	wtID := "noleak-wt"
	if _, _, _, _, err := prepareProcessWorkspace(NewArgs{
		Cwd:            repo,
		Name:           "noleak",
		Worktree:       true,
		WorkspaceGuest: "relative/bad",
	}, wtID, process.GuestHome); err == nil {
		t.Fatal("expected error for invalid WorkspaceGuest on worktree")
	}
	if matches, _ := filepath.Glob(filepath.Join(WorktreesDir(), "*")); len(matches) != 0 {
		t.Fatalf("worktree directory leaked after error: %v", matches)
	}
	if branches := wtGit(t, repo, "branch", "--list"); strings.Contains(branches, "noleak") {
		t.Fatalf("git branch leaked after error:\n%s", branches)
	}
}

func TestResolveWalledCustomCommandMirroredWorkspaceAndTraversal(t *testing.T) {
	rootfs := t.TempDir()
	const img = "test-image"
	// Mirrored laptop workspace path is allowed.
	got, err := resolveWalledCustomCommand("/laptop/repo/scripts/run.sh", "/laptop/repo", rootfs, img)
	if err != nil || got != "/laptop/repo/scripts/run.sh" {
		t.Fatalf("mirrored workspace script = (%q, %v)", got, err)
	}
	// Traversal out of wsGuest or ./ must be cleaned and rejected when absent from rootfs.
	for _, bad := range []string{
		"/laptop/repo/../../usr/bin/nonexistent",
		"/work/../../usr/bin/nonexistent",
		"/opt/agents/../etc/shadow",
		"./../../usr/bin/nonexistent",
	} {
		if got, err := resolveWalledCustomCommand(bad, "/laptop/repo", rootfs, img); err == nil {
			t.Errorf("traversal path %q unexpectedly succeeded with %q", bad, got)
		}
	}
}

func TestProcessAgentArgvExpandsTildeAgainstGuestHome(t *testing.T) {
	t.Setenv("HOME", "/host/secret-home")
	outDefault, _, _ := processAgentArgv([]string{"~/bin/tool"}, NewArgs{}, agents.Agent{}, false, false, "")
	if len(outDefault) != 1 || outDefault[0] != process.GuestHome+"/bin/tool" {
		t.Fatalf("default guestHome tilde = %v, want [%s/bin/tool]", outDefault, process.GuestHome)
	}
	outMirrored, _, _ := processAgentArgv([]string{"~/bin/tool"}, NewArgs{GuestHome: "/laptop/user"}, agents.Agent{}, false, false, "")
	if len(outMirrored) != 1 || outMirrored[0] != "/laptop/user/bin/tool" {
		t.Fatalf("mirrored guestHome tilde = %v, want [/laptop/user/bin/tool]", outMirrored)
	}
}

func TestNewSandboxedWalledUnusedIDWorktreeNameAndAdmittedCleanup(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	rf := filepath.Join(tmp, "rootfs")
	if err := os.MkdirAll(filepath.Join(rf, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", filepath.Join(rf, "bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rf, "usr", "bin", "sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	origProbe := probeProcessWall
	probeProcessWall = func(context.Context) (bool, string, string, string) { return true, "0.12.0", "", "" }
	t.Cleanup(func() { probeProcessWall = origProbe })

	origEnsure := ensureWallRootfs
	rootfsCalls := 0
	ensureWallRootfs = func(context.Context, string) (api.ImageRecord, string, error) {
		rootfsCalls++
		return api.ImageRecord{
			Ref:            "example.test/dev:v1",
			Digest:         "sha256:" + strings.Repeat("1", 64),
			PlatformDigest: "sha256:" + strings.Repeat("2", 64),
			Arch:           runtime.GOARCH,
			RootHash:       strings.Repeat("3", 64),
		}, rf, nil
	}
	t.Cleanup(func() { ensureWallRootfs = origEnsure })

	// Existing session whose ID drawID returns first.
	takenID := "taken234"
	existing := &Manifest{Schema: 1, ID: takenID, Name: "keep-me"}
	if err := existing.Save(); err != nil {
		t.Fatal(err)
	}
	origDraw := drawID
	draws := 0
	drawID = func() string {
		draws++
		if draws == 1 {
			return takenID
		}
		return "fresh234"
	}
	t.Cleanup(func() { drawID = origDraw })

	// Create a git repository to verify worktree default name drops -<id>.
	repoParent := t.TempDir()
	repo := filepath.Join(repoParent, "my-service")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	wtGit(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wtGit(t, repo, "add", "README.md")
	wtGit(t, repo, "commit", "-m", "init")

	info, err := New(NewArgs{
		Agent:      "shell",
		Wall:       "process",
		Cwd:        repo,
		Worktree:   true,
		DeferStart: true,
	})
	if err != nil {
		t.Fatalf("New(process worktree): %v", err)
	}
	if info.ID != "fresh234" {
		t.Fatalf("info.ID = %q, want fresh234 (avoid colliding with %s)", info.ID, takenID)
	}
	if info.Name != "my-service" {
		t.Fatalf("worktree default name = %q, want my-service (without -<id> suffix)", info.Name)
	}
	still, err := LoadManifest(takenID)
	if err != nil || still.Name != "keep-me" {
		t.Fatalf("existing session overwritten: %+v, err=%v", still, err)
	}

	// newPlainWalled must also draw through unusedID() so it avoids takenID.
	draws = 0
	drawID = func() string {
		draws++
		if draws == 1 {
			return takenID
		}
		return "plain234"
	}
	plainInfo, err := New(NewArgs{
		Agent:      "shell",
		Wall:       "plain",
		Cwd:        t.TempDir(),
		DeferStart: true,
	})
	if err != nil {
		t.Fatalf("New(plain): %v", err)
	}
	if plainInfo.ID != "plain234" {
		t.Fatalf("plainInfo.ID = %q, want plain234 (avoid colliding with %s)", plainInfo.ID, takenID)
	}

	// cleanupUnadmittedSession returns false once admitted (preserving created
	// workspace folders) and true when unadmitted.
	if cleaned, _ := cleanupUnadmittedSession(nil, info.ID, nil); cleaned {
		t.Fatalf("cleanupUnadmittedSession(%s) = true for admitted session, want false", info.ID)
	}
	if cleaned, _ := cleanupUnadmittedSession(nil, "unadmit1", nil); !cleaned {
		t.Fatal("cleanupUnadmittedSession(unadmit1) = false for unadmitted session, want true")
	}

	// resolveWalledCommandContext checks agent.IsShell rather than literal kind == "shell".
	customShell := agents.Agent{Kind: "alt-shell", IsShell: true}
	got, _, _, err := resolveWalledCommandContext(context.Background(), NewArgs{}, customShell, true, "", "/work", rf, "example.test/dev:v1")
	if err != nil || got != "/bin/sh" {
		t.Fatalf("resolveWalledCommandContext(IsShell=true) = (%q, %v), want (/bin/sh, nil)", got, err)
	}

	// Policy layers merge before secret classification and image pull: a
	// layer-only classifier key is accepted as a classifier secret, refused if
	// listed in ExposedSecrets before ensureWallRootfs runs, and layer idle_stop
	// reaches the saved manifest.
	classifierLayers := []api.Layer{{
		Kind:    api.LayerAll,
		Sandbox: &api.LayerSandbox{IdleStop: "20m"},
		Network: &api.LayerNetwork{Unknown: "classify"},
		Classifier: &api.LayerClassifier{
			Judge:    "model",
			Endpoint: "https://judge.example/v1",
			Model:    "haiku",
			Key:      "JUDGE_KEY",
		},
	}}
	beforeCalls := rootfsCalls
	if _, err := New(NewArgs{
		Name:           "cls-exposed",
		Agent:          "shell",
		Wall:           "process",
		Layers:         classifierLayers,
		Secrets:        map[string]api.Secret{"JUDGE_KEY": "tok"},
		ExposedSecrets: []string{"JUDGE_KEY"},
		DeferStart:     true,
	}); err == nil {
		t.Fatal("New allowed layer classifier key in ExposedSecrets")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "bad_secret" || !strings.Contains(pe.Message, "egress classifier judge key") {
			t.Fatalf("exposed layer classifier key err = %v, want bad_secret for classifier judge key", err)
		}
	}
	if rootfsCalls != beforeCalls {
		t.Fatalf("ensureWallRootfs called %d times on refused policy/secret, want 0", rootfsCalls-beforeCalls)
	}
	drawID = origDraw
	infoCls, err := New(NewArgs{
		Name:       "cls-ok",
		Agent:      "shell",
		Wall:       "process",
		Layers:     classifierLayers,
		Secrets:    map[string]api.Secret{"JUDGE_KEY": "tok"},
		DeferStart: true,
	})
	if err != nil {
		t.Fatalf("New(process with layer classifier key): %v", err)
	}
	mCls, err := LoadManifest(infoCls.ID)
	if err != nil {
		t.Fatal(err)
	}
	if mCls.Wall == nil || mCls.Wall.ClassifierKey != "JUDGE_KEY" || mCls.Wall.IdleStop != "20m" {
		t.Fatalf("process manifest lost merged classifier/idle_stop: %+v", mCls.Wall)
	}

	// InitialArgv validates the placeholder launch binary against the image
	// rootfs and preserves user Argv/Command untouched (Agy #2).
	if _, err := New(NewArgs{
		Name:        "init-bad",
		Wall:        "process",
		Argv:        []string{"/bin/sh"},
		InitialArgv: []string{"missing-placeholder"},
		DeferStart:  true,
	}); err == nil {
		t.Fatal("New accepted missing InitialArgv binary")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "agent_missing" || !strings.Contains(pe.Message, "missing-placeholder") {
			t.Fatalf("missing InitialArgv err = %v, want agent_missing for missing-placeholder", err)
		}
	}
	infoInit, err := New(NewArgs{
		Name:        "init-ok",
		Wall:        "process",
		Argv:        []string{"not-in-image-yet", "--flag"},
		InitialArgv: []string{"sh", "-c", "exec sleep 86400"},
		DeferStart:  true,
	})
	if err != nil {
		t.Fatalf("New(process with InitialArgv): %v", err)
	}
	mInit, err := LoadManifest(infoInit.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(mInit.Agent.Argv, []string{"not-in-image-yet", "--flag"}) ||
		!slices.Equal(mInit.Agent.Command, []string{"not-in-image-yet", "--flag"}) {
		t.Fatalf("InitialArgv clobbered user command: argv=%v command=%v", mInit.Agent.Argv, mInit.Agent.Command)
	}
	if len(mInit.Agent.LaunchArgv) != 3 || (mInit.Agent.LaunchArgv[0] != "/usr/bin/sh" && mInit.Agent.LaunchArgv[0] != "/bin/sh") ||
		mInit.Agent.LaunchArgv[1] != "-c" || mInit.Agent.LaunchArgv[2] != "exec sleep 86400" {
		t.Fatalf("LaunchArgv = %v, want resolved sh placeholder", mInit.Agent.LaunchArgv)
	}
}

func TestSandboxedShellUsesImageShellAndIgnoresHostLoginShell(t *testing.T) {
	// Point host SHELL at a host-only shell that is not in the session image.
	t.Setenv("SHELL", "/usr/bin/fish")

	// 1. processAgentArgv never leaks host LoginShell(); uses a.Shell or /bin/sh.
	shellAgent, ok := agents.Find("shell")
	if !ok {
		t.Fatal("shell agent not found")
	}
	gotDefault, _, _ := processAgentArgv([]string{"$SHELL"}, NewArgs{}, shellAgent, true, false, "/run/bin/hook")
	if len(gotDefault) != 1 || gotDefault[0] != "/bin/sh" {
		t.Fatalf("processAgentArgv($SHELL, no a.Shell) = %v, want [/bin/sh]", gotDefault)
	}
	gotPref, _, _ := processAgentArgv([]string{"$SHELL"}, NewArgs{Shell: "/bin/zsh"}, shellAgent, true, false, "/run/bin/hook")
	if len(gotPref) != 1 || gotPref[0] != "/bin/zsh" {
		t.Fatalf("processAgentArgv($SHELL, a.Shell=/bin/zsh) = %v, want [/bin/zsh]", gotPref)
	}

	// 2. newSandboxedWalled expands "$SHELL" against the session image rootfs
	// (/bin/bash when present, /bin/sh otherwise, or explicit a.Shell).
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Cleanup(func() { _ = image.RemoveTree(paths.ImagesDir()) })

	rf := filepath.Join(tmp, "rootfs")
	if err := os.MkdirAll(filepath.Join(rf, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", filepath.Join(rf, "bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rf, "usr", "bin", "sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rf, "usr", "bin", "bash"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rf, "usr", "bin", "zsh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	origProbe := probeProcessWall
	probeProcessWall = func(context.Context) (bool, string, string, string) {
		return true, "0.12.0", "", ""
	}
	t.Cleanup(func() { probeProcessWall = origProbe })

	origEnsure := ensureWallRootfs
	ensureWallRootfs = func(context.Context, string) (api.ImageRecord, string, error) {
		return api.ImageRecord{
			Ref:            "example.test/dev:v1",
			Digest:         "sha256:" + strings.Repeat("1", 64),
			PlatformDigest: "sha256:" + strings.Repeat("2", 64),
			Arch:           runtime.GOARCH,
			RootHash:       strings.Repeat("3", 64),
		}, rf, nil
	}
	t.Cleanup(func() { ensureWallRootfs = origEnsure })

	// Default shell with /bin/bash in rootfs picks /bin/bash.
	infoBash, err := New(NewArgs{Name: "sh-bash", Agent: "shell", Wall: "process", DeferStart: true})
	if err != nil {
		t.Fatalf("New(shell, bash rootfs): %v", err)
	}
	mBash, err := LoadManifest(infoBash.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(mBash.Agent.Argv) == 0 || mBash.Agent.Argv[0] != "/bin/bash" {
		t.Fatalf("newSandboxedWalled shell argv (bash present) = %v, want /bin/bash", mBash.Agent.Argv)
	}

	// Explicit a.Shell overrides /bin/bash.
	infoZsh, err := New(NewArgs{Name: "sh-zsh", Agent: "shell", Wall: "process", Shell: "/bin/zsh", DeferStart: true})
	if err != nil {
		t.Fatalf("New(shell, a.Shell=/bin/zsh): %v", err)
	}
	mZsh, err := LoadManifest(infoZsh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(mZsh.Agent.Argv) == 0 || mZsh.Agent.Argv[0] != "/bin/zsh" {
		t.Fatalf("newSandboxedWalled shell argv (a.Shell=/bin/zsh) = %v, want /bin/zsh", mZsh.Agent.Argv)
	}

	// Without /bin/bash in rootfs, falls back to /bin/sh (never host /usr/bin/fish).
	if err := os.Remove(filepath.Join(rf, "usr", "bin", "bash")); err != nil {
		t.Fatal(err)
	}
	infoSh, err := New(NewArgs{Name: "sh-only", Agent: "shell", Wall: "process", DeferStart: true})
	if err != nil {
		t.Fatalf("New(shell, sh-only rootfs): %v", err)
	}
	mSh, err := LoadManifest(infoSh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(mSh.Agent.Argv) == 0 || mSh.Agent.Argv[0] != "/bin/sh" {
		t.Fatalf("newSandboxedWalled shell argv (sh-only) = %v, want /bin/sh", mSh.Agent.Argv)
	}
}

func TestCleanupUnadmittedSessionDiscardsDirtyWorktreeAndReportsFailure(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	repo := initWorktreeTestRepo(t)
	id := NewID()
	gi, err := makeWorktree(repo, "dirty-unadmitted", id, "")
	if err != nil {
		t.Fatalf("makeWorktree: %v", err)
	}
	// Simulate an untracked file copied by .worktreeinclude into the fresh worktree.
	if err := os.WriteFile(filepath.Join(gi.Worktree, ".env.local"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}

	cause := UserError("capacity", "host is full", "Try again later.")
	cleaned, got := cleanupUnadmittedSession(cause, id, gi)
	if !cleaned || !errors.Is(got, cause) {
		t.Fatalf("cleanupUnadmittedSession = (%v, %v), want (true, %v)", cleaned, got, cause)
	}
	if _, err := os.Stat(gi.Worktree); !os.IsNotExist(err) {
		t.Fatalf("dirty unadmitted worktree still exists: stat err = %v", err)
	}
	if branches := wtGit(t, repo, "branch", "--list", gi.Branch); strings.TrimSpace(branches) != "" {
		t.Fatalf("unadmitted branch %s was not deleted: %q", gi.Branch, branches)
	}
	if _, err := os.Stat(paths.SessionDir(id)); !os.IsNotExist(err) {
		t.Fatalf("session dir still exists after cleanupUnadmittedSession: %v", err)
	}

	// When discardWorktree fails, cleanupUnadmittedSession surfaces worktreeStays.
	failID := NewID()
	keptWT := filepath.Join(t.TempDir(), "wt-kept")
	if err := os.MkdirAll(keptWT, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeGI := &GitInfo{RepoRoot: filepath.Join(t.TempDir(), "missing-repo"), Worktree: keptWT, Branch: "kept-branch"}
	cleaned, wrapped := cleanupUnadmittedSession(cause, failID, fakeGI)
	var pe *proto.Error
	if !cleaned || !errors.As(wrapped, &pe) || !strings.Contains(pe.Message, fakeGI.Worktree) || !strings.Contains(pe.Message, fakeGI.Branch) {
		t.Fatalf("wrapped = (%v, %#v), want (true, worktreeStays note naming %s and %s)", cleaned, wrapped, fakeGI.Worktree, fakeGI.Branch)
	}
}
