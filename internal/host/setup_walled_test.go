package host

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/ring"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func TestResolveHostWalledSetupHooksTrustAndResumeFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable bits are not tested on Windows")
	}
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	// Plant a host hook under ~/.config/<brand>/hooks/setup to prove walled
	// sessions NEVER fall back to host-side hooks.
	hostHookFile := hostHookPath("setup")
	if err := os.MkdirAll(filepath.Dir(hostHookFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostHookFile, []byte("#!/bin/sh\necho host-hook\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(tmp, "app")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	// No repository script -> walled session gets no hook (never hostHookFile).
	got, err := resolveSandboxedSetupHooks(NewArgs{}, repo, "/work/app", false, nil)
	if err != nil {
		t.Fatalf("empty repo err: %v", err)
	}
	if got.any() {
		t.Fatalf("empty repo must not inherit host hook, got %+v", got)
	}

	// Add executable .<brand>/setup.
	setupPath := filepath.Join(repo, "."+brand.Name, "setup")
	if err := os.MkdirAll(filepath.Dir(setupPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(setupPath, []byte("#!/bin/sh\necho setup-v1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Untrusted -> returns walled SetupQuestion with v2 hash.
	_, err = resolveSandboxedSetupHooks(NewArgs{}, repo, "/work/app", false, nil)
	q := question(t, err)
	if !q.Walled || q.Repo != repo || q.Script != setupPath || q.Hash == "" {
		t.Fatalf("unexpected walled SetupQuestion: %+v", q)
	}

	// --no-setup-script skips without reading scripts.
	got, err = resolveSandboxedSetupHooks(NewArgs{Setup: api.SetupSkip}, repo, "/work/app", false, nil)
	if err != nil || got.any() {
		t.Fatalf("--no-setup-script = (%+v, %v), want empty nil", got, err)
	}

	// Remembered refusal skips without asking.
	got, err = resolveSandboxedSetupHooks(NewArgs{SetupTrust: map[string]bool{repo: false}}, repo, "/work/app", false, nil)
	if err != nil || got.any() {
		t.Fatalf("refused repo = (%+v, %v), want empty nil", got, err)
	}

	// Matching hash approves and sets both SetupHook and ResumeHook (idempotent re-run).
	got, err = resolveSandboxedSetupHooks(NewArgs{SetupHashes: map[string]string{repo: q.Hash}}, repo, "/work/app", false, nil)
	if err != nil {
		t.Fatalf("trusted hash err: %v", err)
	}
	wantGuest := "/work/app/." + brand.Name + "/setup"
	if got.setupGuest != wantGuest || got.resumeGuest != wantGuest || got.rootGuest != "/work/app" ||
		got.hash != q.Hash || got.setupSHA == "" || got.resumeSHA != got.setupSHA {
		t.Fatalf("trusted walled hooks = %+v", got)
	}

	// Verify walledResumeHook allows unchanged script and skips modified script.
	m := &Manifest{
		ID: "wl01test",
		Wall: &WallRecord{
			Level:         "process",
			Driver:        "process",
			WorkspaceHost: repo,
		},
	}
	applyWalledSetupHooks(m, got)
	if rh := resumeHook(m); rh != wantGuest {
		t.Fatalf("resumeHook unchanged = %q, want %q", rh, wantGuest)
	}

	// Modify setup script -> next start asks again AND resumeHook skips it.
	if err := os.WriteFile(setupPath, []byte("#!/bin/sh\necho setup-v2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveSandboxedSetupHooks(NewArgs{SetupHashes: map[string]string{repo: q.Hash}}, repo, "/work/app", false, nil); err == nil {
		t.Fatal("changed script with old hash should ask again")
	}
	if rh := resumeHook(m); rh != "" {
		t.Fatalf("resumeHook after edit = %q, want empty", rh)
	}
}

func TestResolveProvidedWalledSetupHooksAndSeedRebind(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable bits are not tested on Windows")
	}
	repo := t.TempDir()
	setupPath := filepath.Join(repo, "."+brand.Name, "setup")
	if err := os.MkdirAll(filepath.Dir(setupPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(setupPath, []byte("#!/bin/sh\necho seed-setup\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	rs := sandbox.InspectSetupScripts(repo, repo)
	if rs == nil {
		t.Fatal("expected inspected setup scripts")
	}

	// Untrusted -> walled SetupQuestion.
	_, err := resolveProvidedWalledSetupHooks(NewArgs{RepoSetup: rs}, "/work/scratch")
	q := question(t, err)
	if !q.Walled || q.Hash != rs.Hash {
		t.Fatalf("provided question = %+v, want walled hash %s", q, rs.Hash)
	}

	// Lazy error is overridden by --no-setup-script, returned otherwise.
	badRS := &api.RepoSetupScripts{
		Repo:        repo,
		ErrorCode:   api.CodeSetupOutside,
		ErrorScript: "." + brand.Name + "/setup",
	}
	if got, err := resolveProvidedWalledSetupHooks(NewArgs{Setup: api.SetupSkip, RepoSetup: badRS}, "/work"); err != nil || got.any() {
		t.Fatalf("--no-setup-script with badRS = (%+v, %v), want empty nil", got, err)
	}
	if _, err := resolveProvidedWalledSetupHooks(NewArgs{RepoSetup: badRS}, "/work"); err == nil {
		t.Fatal("expected setup_outside error for badRS")
	} else {
		var pe *proto.Error
		if b, _ := json.Marshal(err); !strings.Contains(string(b), api.CodeSetupOutside) && pe == nil {
			if err.Error() == "" {
				t.Fatalf("unexpected error: %v", err)
			}
		}
	}

	// Approved provided hooks rebind cleanly when seeded workspace moves from /work/scratch -> /work/myrepo.
	got, err := resolveProvidedWalledSetupHooks(NewArgs{
		SetupHashes: map[string]string{repo: rs.Hash},
		RepoSetup:   rs,
	}, "/work/scratch")
	if err != nil {
		t.Fatalf("approved provided hooks err: %v", err)
	}
	m := &Manifest{
		ID: "sd01test",
		Wall: &WallRecord{
			Level:          "process",
			Driver:         "process",
			WorkspaceHost:  "/tmp/work/myrepo",
			WorkspaceGuest: "/work/myrepo",
		},
		SeedRepos: []api.SeedRepoRecord{{Name: "myrepo", Dir: "/tmp/work/myrepo"}},
	}
	applyWalledSetupHooks(m, got)
	rebindSeededSetupHooks(m)
	want := "/work/myrepo/." + brand.Name + "/setup"
	if m.SetupHook != want || m.ResumeHook != want || m.RunHook != want || m.Wall.SetupRootGuest != "/work/myrepo" {
		t.Fatalf("rebindSeededSetupHooks got setup=%q resume=%q run=%q root=%q", m.SetupHook, m.ResumeHook, m.RunHook, m.Wall.SetupRootGuest)
	}
}

func TestStartArgvWithStatusIsolatesFD3FromScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh status pipe test runs on Unix only")
	}
	dir := t.TempDir()
	// Script deliberately tries to forge exit code 0 on fd 3, then exits 7.
	script := filepath.Join(dir, "setup")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 0 >&3 2>/dev/null || true\necho from-setup\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	argv := startArgvWithPipes([]string{"/bin/sh", "-c", "echo from-agent"}, script, []string{brand.Env("HOOK") + "=setup"}, nil, true, false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.ExtraFiles = []*os.File{w}
	out, err := cmd.CombinedOutput()
	_ = w.Close()
	if err != nil {
		t.Fatalf("wrapper failed: %v\n%s", err, string(out))
	}
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil {
		t.Fatalf("read status pipe: %v", err)
	}
	if strings.TrimSpace(line) != "7" {
		t.Fatalf("status pipe reported %q, want %q (script must not forge fd 3)", strings.TrimSpace(line), "7")
	}
	text := string(out)
	if !strings.Contains(text, "from-setup") || !strings.Contains(text, "exited with 7; the agent starts anyway") || !strings.Contains(text, "from-agent") {
		t.Fatalf("unexpected terminal output:\n%s", text)
	}
}

func TestStartArgvWithPipesCapturesOnlySetupOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh pipe test runs on Unix only")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "setup")
	body := "#!/bin/sh\necho 0 >&3 2>/dev/null || true\necho setup-stdout\necho setup-stderr >&2\nexit 7\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}

	sr, sw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer sr.Close()
	or, ow, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer or.Close()

	agentArgv := []string{"/bin/sh", "-c", "echo AGENT_STDOUT_SECRET; echo AGENT_STDERR_SECRET >&2; echo FORGED >&4 2>/dev/null || true"}
	argv := startArgvWithPipes(agentArgv, script, []string{brand.Env("HOOK") + "=setup"}, nil, true, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.ExtraFiles = []*os.File{sw, ow}
	agentOut, err := cmd.CombinedOutput()
	_ = sw.Close()
	_ = ow.Close()
	if err != nil {
		t.Fatalf("wrapper failed: %v\n%s", err, string(agentOut))
	}

	statusLine, err := bufio.NewReader(sr).ReadString('\n')
	if err != nil {
		t.Fatalf("read status pipe: %v", err)
	}
	if strings.TrimSpace(statusLine) != "7" {
		t.Fatalf("status pipe = %q, want 7", strings.TrimSpace(statusLine))
	}
	setupBytes, err := io.ReadAll(or)
	if err != nil {
		t.Fatalf("read setup output pipe: %v", err)
	}
	setupText := string(setupBytes)
	for _, want := range []string{"running " + script, "setup-stdout", "setup-stderr", "exited with 7; the agent starts anyway"} {
		if !strings.Contains(setupText, want) {
			t.Errorf("setup output pipe missing %q:\n%s", want, setupText)
		}
	}
	for _, forbidden := range []string{"AGENT_STDOUT_SECRET", "AGENT_STDERR_SECRET", "FORGED"} {
		if strings.Contains(setupText, forbidden) {
			t.Errorf("setup output pipe leaked agent output %q:\n%s", forbidden, setupText)
		}
	}
	agentText := string(agentOut)
	for _, want := range []string{"AGENT_STDOUT_SECRET", "AGENT_STDERR_SECRET"} {
		if !strings.Contains(agentText, want) {
			t.Errorf("agent terminal output missing %q:\n%s", want, agentText)
		}
	}
}

func TestStartArgvWithPipesOutputFDWithoutStatusFD(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh pipe test runs on Unix only")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "setup")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho setup-only-out\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// fd 3 placeholder (unused) and fd 4 output pipe.
	placeholderR, placeholderW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer placeholderR.Close()
	or, ow, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer or.Close()

	agentArgv := []string{"/bin/sh", "-c", "echo AGENT_OUT; echo LEAK >&4 2>/dev/null || true"}
	argv := startArgvWithPipes(agentArgv, script, nil, nil, false, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.ExtraFiles = []*os.File{placeholderW, ow}
	agentOut, err := cmd.CombinedOutput()
	_ = placeholderW.Close()
	_ = ow.Close()
	if err != nil {
		t.Fatalf("wrapper failed: %v\n%s", err, string(agentOut))
	}
	setupBytes, err := io.ReadAll(or)
	if err != nil {
		t.Fatalf("read setup output pipe: %v", err)
	}
	setupText := string(setupBytes)
	if !strings.Contains(setupText, "setup-only-out") || !strings.Contains(setupText, "exited with 3") {
		t.Fatalf("setup output pipe missing hook output:\n%s", setupText)
	}
	if strings.Contains(setupText, "AGENT_OUT") || strings.Contains(setupText, "LEAK") {
		t.Fatalf("setup output pipe leaked agent output:\n%s", setupText)
	}
	if !strings.Contains(string(agentOut), "AGENT_OUT") || strings.Contains(string(agentOut), "setup-only-out") {
		t.Fatalf("unexpected agent terminal output:\n%s", string(agentOut))
	}
}

func TestHolderWatchSetupWritesSetupLogAndGuestEvents(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rt"))

	// Unwalled mode writes setup output to paths.SetupLog(id) and forwards CRLF to the ring.
	sr, sw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	or, ow, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var logBuf strings.Builder
	h := &Holder{
		id:      "hsu00001",
		m:       &Manifest{ID: "hsu00001", Name: "demo", Agent: AgentInfo{Kind: "shell"}},
		log:     newHolderLog(&logBuf, nil),
		ring:    ring.New(1 << 16),
		clients: map[*hclient]struct{}{},
		setup:   holderSetup{statusR: sr, outR: or, hook: "/work/app/setup", kind: "setup"},
	}
	h.startSetupWatch()
	_, _ = ow.WriteString("step one\nstep two\n")
	_ = ow.Close()
	_, _ = sw.WriteString("0\n")
	_ = sw.Close()
	h.waitSetupWatch()

	gotSetup, err := os.ReadFile(paths.SetupLog("hsu00001"))
	if err != nil {
		t.Fatalf("read setup.log: %v", err)
	}
	if !strings.Contains(string(gotSetup), "step one") || !strings.Contains(string(gotSetup), "step two") {
		t.Errorf("setup.log missing lines:\n%s", string(gotSetup))
	}
	ringData, _ := h.ring.ReadFrom(0)
	if gotRing := string(ringData); !strings.Contains(gotRing, "step one\r\nstep two\r\n") {
		t.Errorf("ring missing CRLF setup output: %q", gotRing)
	}

	// Guest mode emits setup_output events BEFORE the setup completion event.
	gsr, gsw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	gor, gow, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	evR, evW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer evR.Close()
	gh := &Holder{
		id:      "hsu00002",
		m:       &Manifest{ID: "hsu00002", Name: "demo", Agent: AgentInfo{Kind: "shell"}},
		log:     newHolderLog(&logBuf, nil),
		ring:    ring.New(1 << 16),
		clients: map[*hclient]struct{}{},
		guest:   &guestConfig{events: evW},
		setup:   holderSetup{statusR: gsr, outR: gor, hook: "/work/app/setup", kind: "setup"},
	}
	gh.startSetupWatch()
	_, _ = gow.WriteString("guest setup line 1\nguest setup line 2\n")
	_ = gow.Close()
	_, _ = gsw.WriteString("0\n")
	_ = gsw.Close()
	gh.waitSetupWatch()
	_ = evW.Close()

	var events []GuestEvent
	sc := bufio.NewScanner(evR)
	for sc.Scan() {
		var ev GuestEvent
		if json.Unmarshal(sc.Bytes(), &ev) == nil {
			events = append(events, ev)
		}
	}
	var sawOutputAt, sawSetupAt = -1, -1
	var lines []string
	for i, ev := range events {
		switch ev.Type {
		case "setup_output":
			if sawOutputAt < 0 {
				sawOutputAt = i
			}
			lines = append(lines, ev.Lines...)
		case "setup":
			sawSetupAt = i
		}
	}
	if sawOutputAt < 0 || sawSetupAt < 0 || sawOutputAt >= sawSetupAt {
		t.Fatalf("expected setup_output before setup event, got %+v", events)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "guest setup line 1") || !strings.Contains(joined, "guest setup line 2") {
		t.Errorf("guest setup_output lines = %q", joined)
	}
}

func TestHolderWatchSetupCapsGuestEventJSONBytes(t *testing.T) {
	gsr, gsw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	gor, gow, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	evR, evW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer evR.Close()

	var logBuf strings.Builder
	gh := &Holder{
		id:      "hsu00003",
		m:       &Manifest{ID: "hsu00003", Name: "utf8-demo", Agent: AgentInfo{Kind: "shell"}},
		log:     newHolderLog(&logBuf, nil),
		ring:    ring.New(1 << 16),
		clients: map[*hclient]struct{}{},
		guest:   &guestConfig{events: evW},
		setup:   holderSetup{statusR: gsr, outR: gor, hook: "/work/app/setup", kind: "setup"},
	}
	gh.startSetupWatch()

	// Drain evR concurrently (as guest/relay.go does) using the exact 64 KiB
	// scanner cap from internal/guest/relay.go so the OS pipe never fills.
	type scanRes struct {
		outputEvents int
		totalLines   int
		sawSetup     bool
		maxFrame     int
		err          error
	}
	resCh := make(chan scanRes, 1)
	go func() {
		sc := bufio.NewScanner(evR)
		sc.Buffer(make([]byte, 4096), 64<<10)
		var r scanRes
		for sc.Scan() {
			raw := sc.Bytes()
			if len(raw) > r.maxFrame {
				r.maxFrame = len(raw)
			}
			var ev GuestEvent
			if err := json.Unmarshal(raw, &ev); err != nil {
				r.err = err
				resCh <- r
				return
			}
			switch ev.Type {
			case "setup_output":
				r.outputEvents++
				r.totalLines += len(ev.Lines)
			case "setup":
				r.sawSetup = true
			}
		}
		r.err = sc.Err()
		resCh <- r
	}()

	// 80 lines of 500 runes mixing 3-byte UTF-8 and JSON-escaped <>&"\ runes.
	dense := strings.Repeat("─<>&\"\\", 83) + "ab"
	for range 80 {
		if _, err := gow.WriteString(dense + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	_ = gow.Close()
	_, _ = gsw.WriteString("0\n")
	_ = gsw.Close()
	gh.waitSetupWatch()
	_ = evW.Close()

	res := <-resCh
	if res.err != nil {
		t.Fatalf("scanner/unmarshal failed: %v", res.err)
	}
	if res.maxFrame > 20<<10 {
		t.Errorf("largest emitted GuestEvent JSON frame = %d bytes, want <= %d bytes", res.maxFrame, 20<<10)
	}
	if res.outputEvents < 2 || res.totalLines < 80 || !res.sawSetup {
		t.Fatalf("got outputEvents=%d totalLines=%d sawSetup=%v, want >=2 events, >=80 lines, sawSetup=true",
			res.outputEvents, res.totalLines, res.sawSetup)
	}
}

func TestResolveSandboxedSetupHooksRefusalAndWorktreeDiscard(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable bits are not tested on Windows")
	}
	alertHome(t)
	repo := t.TempDir()

	// Part 1: Host repo refusal must NOT fall through to a.RepoSetup.
	provided := &api.RepoSetupScripts{
		Repo:        "/laptop/other",
		Hash:        "deadbeef",
		HasSetup:    true,
		SetupSHA256: "deadbeef",
	}
	got, err := resolveSandboxedSetupHooks(NewArgs{
		SetupTrust:  map[string]bool{repo: false},
		SetupHashes: map[string]string{"/laptop/other": "deadbeef"},
		RepoSetup:   provided,
	}, repo, "/work/app", false, nil)
	if err != nil || got.any() {
		t.Fatalf("refused host repo fell through to RepoSetup: got=%+v err=%v", got, err)
	}

	// Part 2: When resolveProvidedWalledSetupHooks prompts/errors, newly created
	// worktree gi must be discarded before returning.
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	gitRepo := setupRepo(t)
	gi, err := makeWorktree(gitRepo, "walled-setup", NewID(), "")
	if err != nil {
		t.Fatalf("makeWorktree: %v", err)
	}
	if _, err := os.Stat(gi.Worktree); err != nil {
		t.Fatalf("worktree not created: %v", err)
	}
	_, err = resolveSandboxedSetupHooks(NewArgs{
		RepoSetup: provided, // untrusted -> returns setup_trust prompt
	}, gi.Worktree, "/work/app", false, gi)
	if err == nil {
		t.Fatal("expected setup_trust prompt from RepoSetup")
	}
	if _, statErr := os.Stat(gi.Worktree); !os.IsNotExist(statErr) {
		t.Fatalf("worktree %s was not discarded after RepoSetup prompt (stat err = %v)", gi.Worktree, statErr)
	}
}
