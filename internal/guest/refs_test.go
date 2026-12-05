package guest

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestCollectRefsAndTurnDoneEmission(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	workDir := t.TempDir()
	runGit(workDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "f.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", "f.txt")
	runGit(workDir, "commit", "-m", "initial")
	mainOID := runGit(workDir, "rev-parse", "refs/heads/main")

	runGit(workDir, "checkout", "-b", "feature/cp")
	if err := os.WriteFile(filepath.Join(workDir, "f.txt"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", "f.txt")
	runGit(workDir, "commit", "-m", "second")
	featOID := runGit(workDir, "rev-parse", "refs/heads/feature/cp")

	// Set up a runner with a ctl pipe and a holder pointing at workDir.
	ctlR, ctlW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ctlR.Close()
	defer ctlW.Close()

	r := &runner{
		runDir:  t.TempDir(),
		ctlW:    proto.NewWriter(ctlW),
		managed: map[int]struct{}{},
		holders: map[string]*managedHolder{
			"abcd2345": {
				id:             "abcd2345",
				cwd:            workDir,
				workspaceGuest: workDir,
				env:            os.Environ(),
			},
		},
		stopCh: make(chan struct{}),
	}

	got := r.collectRefs(context.Background(), "abcd2345")
	if got["main"] != mainOID || got["feature/cp"] != featOID {
		t.Fatalf("collectRefs = %v, want main=%s feature/cp=%s", got, mainOID, featOID)
	}

	// Verify readHolderEvents emits "refs" immediately before forwarding "turn_done".
	evR, evW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan host.GuestEvent, 1)
	startReplied := make(chan struct{})
	close(startReplied)

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.readHolderEvents(context.Background(), "abcd2345", evR, started, startReplied)
	}()

	writeGE := func(ge host.GuestEvent) {
		b, _ := json.Marshal(ge)
		if _, err := evW.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	writeGE(host.GuestEvent{Type: "started", Session: "abcd2345", HolderPID: 10, AgentPID: 20, Cols: 80, Rows: 24})
	<-started
	writeGE(host.GuestEvent{Type: "alert", Session: "abcd2345", Kind: "turn_done", TurnNS: int64(2 * time.Second)})
	_ = evW.Close()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("readHolderEvents did not finish")
	}

	rd := bufio.NewReader(ctlR)
	f1, err := proto.Read(rd)
	if err != nil {
		t.Fatalf("read first ctl event: %v", err)
	}
	var ev1 Event
	if err := json.Unmarshal(f1.Payload, &ev1); err != nil {
		t.Fatal(err)
	}
	f2, err := proto.Read(rd)
	if err != nil {
		t.Fatalf("read second ctl event: %v", err)
	}
	var ev2 Event
	if err := json.Unmarshal(f2.Payload, &ev2); err != nil {
		t.Fatal(err)
	}
	if ev1.Type != "refs" || ev1.Refs["main"] != mainOID || ev1.Refs["feature/cp"] != featOID {
		t.Fatalf("first event = %+v, want refs with main & feature/cp", ev1)
	}
	if ev2.Type != "alert" || ev2.Kind != "turn_done" {
		t.Fatalf("second event = %+v, want turn_done alert", ev2)
	}
}

func TestCollectRefsWorksWithEmptyPATH(t *testing.T) {
	gitPath := ""
	for _, candidate := range []string{"/usr/bin/git", "/usr/local/bin/git", "/bin/git"} {
		if fi, err := os.Stat(candidate); err == nil && !fi.IsDir() {
			gitPath = candidate
			break
		}
	}
	if gitPath == "" {
		t.Skip("no standard system git path available")
	}

	workDir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(gitPath, append([]string{"-C", workDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "a.txt"), []byte("hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "a.txt")
	runGit("commit", "-m", "init")
	mainOID := runGit("rev-parse", "refs/heads/main")

	t.Setenv("PATH", "")

	r := &runner{
		runDir:  t.TempDir(),
		managed: map[int]struct{}{},
		holders: map[string]*managedHolder{
			"abcd2345": {
				id:             "abcd2345",
				cwd:            workDir,
				workspaceGuest: workDir,
				env:            []string{"PATH="},
			},
		},
	}

	got := r.collectRefs(context.Background(), "abcd2345")
	if got["main"] != mainOID {
		t.Fatalf("collectRefs with empty PATH = %v, want main=%s", got, mainOID)
	}
}

func TestSessionContextAndCollectRefsPrimaryAndUnknownSession(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	makeRepo := func(branch string) (string, string) {
		t.Helper()
		dir := t.TempDir()
		run := func(args ...string) string {
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Test",
				"GIT_AUTHOR_EMAIL=test@example.invalid",
				"GIT_COMMITTER_NAME=Test",
				"GIT_COMMITTER_EMAIL=test@example.invalid",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
			return strings.TrimSpace(string(out))
		}
		run("init", "-b", branch)
		if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte(branch+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		run("add", "f.txt")
		run("commit", "-m", "init")
		return dir, run("rev-parse", "HEAD")
	}

	primDir, primOID := makeRepo("primary-branch")
	childDir, childOID := makeRepo("child-branch")

	// Zero-value r.managed (nil map) also verifies Agy #10 nil-map safety.
	r := &runner{runDir: t.TempDir()}
	r.registerStartedHolder("zzzz9999", &managedHolder{
		id:             "zzzz9999",
		cwd:            primDir,
		workspaceGuest: primDir,
		env:            os.Environ(),
	}, host.GuestEvent{HolderPID: 10, AgentPID: 11})
	r.registerStartedHolder("aaaa1111", &managedHolder{
		id:             "aaaa1111",
		cwd:            childDir,
		workspaceGuest: childDir,
		env:            os.Environ(),
	}, host.GuestEvent{HolderPID: 20, AgentPID: 21})

	// Empty session ID must deterministically choose primarySession ("zzzz9999"),
	// never flip randomly to "aaaa1111".
	for range 20 {
		cwd, _, err := r.sessionContext("")
		if err != nil || cwd != primDir {
			t.Fatalf("sessionContext(\"\") = (%q, %v), want (%q, nil)", cwd, err, primDir)
		}
	}
	refs := r.collectRefs(context.Background(), "")
	if refs["primary-branch"] != primOID || refs["child-branch"] != "" {
		t.Fatalf("collectRefs(\"\") = %v, want primary-branch=%s", refs, primOID)
	}

	// Explicit unknown session ID must fail closed instead of falling back.
	if _, _, err := r.sessionContext("missing99"); err == nil {
		t.Fatal("expected sessionContext(missing99) to fail")
	}
	if unknownRefs := r.collectRefs(context.Background(), "missing99"); len(unknownRefs) != 0 {
		t.Fatalf("collectRefs(missing99) = %v, want nil/empty", unknownRefs)
	}

	// After primary exits, empty session ID deterministically falls back to
	// the lexicographically smallest live holder ("aaaa1111").
	r.mu.Lock()
	delete(r.holders, "zzzz9999")
	r.mu.Unlock()
	cwd, _, err := r.sessionContext("")
	if err != nil || cwd != childDir {
		t.Fatalf("sessionContext(\"\") after primary exit = (%q, %v), want (%q, nil)", cwd, err, childDir)
	}
	refsAfter := r.collectRefs(context.Background(), "")
	if refsAfter["child-branch"] != childOID {
		t.Fatalf("collectRefs(\"\") after primary exit = %v, want child-branch=%s", refsAfter, childOID)
	}
}

func TestCollectRefsEnforcesNameAndEncodedByteBudget(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "f.txt")
	runGit("commit", "-m", "init")
	oid := runGit("rev-parse", "HEAD")

	// Create an overlong branch name (> maxGuestRefNameRunes) that must be skipped.
	longSeg := strings.Repeat("a", 55)
	overlong := strings.Join([]string{longSeg, longSeg, longSeg, longSeg, longSeg}, "/")
	runGit("update-ref", "refs/heads/"+overlong, oid)

	// Create 128 valid branches whose names are <= 256 runes each but whose
	// multi-byte UTF-8 / JSON encoding would exceed MaxCtlMessageBytes (64 KiB)
	// if all 128 were returned.
	segUTF8 := strings.Repeat("é", 40) // 40 runes, 80 UTF-8 bytes
	for i := range maxGuestRefs {
		name := fmt.Sprintf("b%03d/%s/%s/%s/%s/%s", i, segUTF8, segUTF8, segUTF8, segUTF8, segUTF8)
		runGit("update-ref", "refs/heads/"+name, oid)
	}

	r := &runner{
		runDir:         t.TempDir(),
		baseCwd:        dir,
		workspaceGuest: dir,
		baseEnv:        os.Environ(),
		managed:        map[int]struct{}{},
	}
	refs := r.collectRefs(t.Context(), "")
	if len(refs) == 0 || len(refs) >= maxGuestRefs {
		t.Fatalf("collectRefs len = %d, want 0 < len < %d (byte budget should cap before entry count)", len(refs), maxGuestRefs)
	}
	if _, has := refs[overlong]; has {
		t.Fatalf("collectRefs included overlong branch name (%d runes)", len(overlong))
	}
	evRaw, err := json.Marshal(Event{Type: "refs", Session: "sess1234", Refs: refs})
	if err != nil {
		t.Fatal(err)
	}
	if len(evRaw) > MaxCtlMessageBytes {
		t.Fatalf("encoded refs TEvent = %d bytes, exceeds MaxCtlMessageBytes (%d)", len(evRaw), MaxCtlMessageBytes)
	}
	resRaw, err := json.Marshal(RefsResp{Refs: refs})
	if err != nil {
		t.Fatal(err)
	}
	respRaw, err := json.Marshal(proto.Response{ID: 1, OK: true, Result: resRaw})
	if err != nil {
		t.Fatal(err)
	}
	if len(respRaw) > MaxCtlMessageBytes {
		t.Fatalf("encoded refs TResponse = %d bytes, exceeds MaxCtlMessageBytes (%d)", len(respRaw), MaxCtlMessageBytes)
	}
}
