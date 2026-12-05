package guest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

func startTestGuestRunner(t *testing.T, runDir string) (*link.Session, *link.Stream, *bufio.Reader, *proto.Writer, func()) {
	t.Helper()
	supConn, guestConn := net.Pipe()
	if err := supConn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- RunConn(guestConn, runDir)
	}()

	sup := link.New(supConn, link.Supervisor, link.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctl, err := sup.Open(ctx, link.KindCtl, nil)
	if err != nil {
		_ = sup.Close()
		t.Fatalf("open ctl: %v", err)
	}
	w := proto.NewWriter(ctl)
	r := bufio.NewReaderSize(ctl, 64<<10)
	cleanup := func() {
		_ = ctl.Close()
		_ = sup.Close()
		_ = supConn.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
	return sup, ctl, r, w, cleanup
}

func ctlExecReq(t *testing.T, r *bufio.Reader, w *proto.Writer, id uint64, args ExecReq) proto.Response {
	t.Helper()
	b, _ := json.Marshal(args)
	if err := w.WriteJSON(proto.TRequest, proto.Request{ID: id, Op: "exec", Args: b}); err != nil {
		t.Fatalf("write ctl exec: %v", err)
	}
	for {
		f, err := proto.Read(r)
		if err != nil {
			t.Fatalf("read ctl reply for exec: %v", err)
		}
		if f.Type == proto.TResponse {
			var resp proto.Response
			if err := json.Unmarshal(f.Payload, &resp); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if resp.ID == id {
				return resp
			}
		}
	}
}

func TestGuestExecSemanticsAndClientCloseKill(t *testing.T) {
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	sup, _, ctlR, ctlW, cleanup := startTestGuestRunner(t, runDir)
	defer cleanup()

	runExec := func(id string, argv []string, timeoutMS int64, stdinData string) (int, string, string) {
		t.Helper()
		resp := ctlExecReq(t, ctlR, ctlW, 1, ExecReq{
			ID:        id,
			Argv:      argv,
			Cwd:       tmp,
			TimeoutMS: timeoutMS,
		})
		if !resp.OK {
			t.Fatalf("ctl exec %s failed: %+v", id, resp.Error)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		st, err := sup.Open(ctx, link.KindExec, ExecHeader{ID: id})
		if err != nil {
			t.Fatalf("open exec stream %s: %v", id, err)
		}
		defer st.Close()
		if stdinData != "" {
			if _, err := st.Write([]byte(stdinData)); err != nil {
				t.Fatalf("write stdin: %v", err)
			}
		}
		if err := st.CloseWrite(); err != nil {
			t.Fatalf("close write: %v", err)
		}
		var out, errOut bytes.Buffer
		code, err := api.ReadExecStream(st, &out, &errOut)
		if err != nil {
			t.Fatalf("ReadExecStream %s: %v", id, err)
		}
		return code, out.String(), errOut.String()
	}

	// 1. Separate stdout & stderr + stdin EOF via CloseWrite.
	code, out, errOut := runExec("e1", []string{"/bin/sh", "-c", "read line; echo OUT:$line; echo ERR:oops >&2"}, 5000, "hello\n")
	if code != 0 || strings.TrimSpace(out) != "OUT:hello" || strings.TrimSpace(errOut) != "ERR:oops" {
		t.Fatalf("e1 = (%d, %q, %q)", code, out, errOut)
	}

	// 2. Non-zero exit code (`false` -> 1).
	code, _, _ = runExec("e2", []string{"/bin/sh", "-c", "exit 1"}, 5000, "")
	if code != 1 {
		t.Fatalf("e2 exit = %d, want 1", code)
	}

	// 3. Command not found -> 127.
	code, _, _ = runExec("e3", []string{"no-such-command-xyz"}, 5000, "")
	if code != 127 {
		t.Fatalf("e3 exit = %d, want 127", code)
	}

	// 4. Non-executable file -> 126.
	nonExec := filepath.Join(tmp, "notexec.sh")
	if err := os.WriteFile(nonExec, []byte("#!/bin/sh\necho hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ = runExec("e4", []string{nonExec}, 5000, "")
	if code != 126 {
		t.Fatalf("e4 exit = %d, want 126", code)
	}

	// 5. Timeout -> 124 (kills running command).
	code, _, _ = runExec("e5", []string{"/bin/sh", "-c", "sleep 30"}, 150, "")
	if code != 124 {
		t.Fatalf("e5 timeout exit = %d, want 124", code)
	}

	// 6. Client close kills silent command immediately after CloseWrite (stdin EOF).
	marker := filepath.Join(tmp, "survived")
	resp := ctlExecReq(t, ctlR, ctlW, 10, ExecReq{
		ID:        "e6",
		Argv:      []string{"/bin/sh", "-c", "echo started; sleep 10; touch " + marker},
		Cwd:       tmp,
		TimeoutMS: 20000,
	})
	if !resp.OK {
		t.Fatalf("ctl exec e6 failed: %+v", resp.Error)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := sup.Open(ctx, link.KindExec, ExecHeader{ID: "e6"})
	if err != nil {
		t.Fatal(err)
	}
	// Half-close stdin; command must stay alive and emit "started".
	_ = st.CloseWrite()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(st, hdr); err != nil {
		t.Fatalf("read started hdr: %v", err)
	}
	// Discard started payload, then close the stream both ways.
	buf := make([]byte, int(hdr[1])|int(hdr[2])<<8|int(hdr[3])<<16|int(hdr[4])<<24)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("read started payload: %v", err)
	}
	_ = st.Close()
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("command survived client close")
	}
}

func TestPrepareSessionEnvSharesCachesAndBrowserWithExecAndChildren(t *testing.T) {
	// prepareFirstSessionEnv mutates process HOME; restore it so repeated
	// runs (-count=3) keep GOPATH/GOMODCACHE intact for later tests.
	t.Setenv("HOME", os.Getenv("HOME"))

	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	runDir := filepath.Join(tmp, "run")
	agentsBin := filepath.Join(tmp, "agents-bin")
	for _, dir := range []string{home, runDir, agentsBin} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	r := &runner{
		runDir: runDir,
		opts:   RunOptions{MicroVM: true, AgentsBinDir: agentsBin},
	}
	wantBrowser := BrowserHelperPath(runDir)
	wantStore := filepath.Join(home, filepath.FromSlash(pnpmStoreCacheRel))

	primaryEnv, perr := r.prepareSessionEnv(context.Background(), context.Background(), StartReq{
		Session:   "prim1111",
		Agent:     "claude",
		Cwd:       "/work/app",
		CacheDirs: []string{".npm/_cacache", pnpmStoreCacheRel},
		Env: []string{
			"HOME=" + home,
			"PATH=/usr/bin:/bin",
			brand.Env("HOOK_SOCK") + "=/run/stale-hook.sock",
			brand.Env("SESSION") + "=prim1111",
		},
	}, true, "")
	if perr != nil {
		t.Fatalf("prepareSessionEnv(first): %+v", perr)
	}

	checkShared := func(label string, env []string) {
		t.Helper()
		m := parseEnvSlice(env)
		if m["BROWSER"] != wantBrowser {
			t.Errorf("%s: BROWSER = %q, want %q", label, m["BROWSER"], wantBrowser)
		}
		if m["pnpm_config_store_dir"] != wantStore {
			t.Errorf("%s: pnpm_config_store_dir = %q, want %q", label, m["pnpm_config_store_dir"], wantStore)
		}
		if m["npm_config_store_dir"] != wantStore {
			t.Errorf("%s: npm_config_store_dir = %q, want %q", label, m["npm_config_store_dir"], wantStore)
		}
		if !strings.HasPrefix(m["PATH"], agentsBin+":") {
			t.Errorf("%s: PATH = %q, want prefix %q", label, m["PATH"], agentsBin+":")
		}
	}

	checkShared("primary", primaryEnv)

	execEnv := r.execBaseEnv([]string{"EXTRA_EXEC=1"})
	checkShared("exec", execEnv)
	execMap := parseEnvSlice(execEnv)
	if execMap["EXTRA_EXEC"] != "1" {
		t.Errorf("exec missing EXTRA_EXEC: %v", execMap)
	}
	if _, has := execMap[brand.Env("HOOK_SOCK")]; has {
		t.Error("exec unexpectedly inherited HOOK_SOCK")
	}
	if _, has := execMap[brand.Env("SESSION")]; has {
		t.Error("exec unexpectedly inherited SESSION")
	}

	childEnv, perr := r.prepareSessionEnv(context.Background(), context.Background(), StartReq{
		Session: "chld2222",
		Agent:   "shell",
		Cwd:     "/work/app",
		Env:     []string{"TERM=xterm-256color", "BROWSER=/bin/spoofed"},
	}, false, "")
	if perr != nil {
		t.Fatalf("prepareSessionEnv(child): %+v", perr)
	}
	checkShared("child", childEnv)
	childMap := parseEnvSlice(childEnv)
	if _, has := childMap[brand.Env("HOOK_SOCK")]; has {
		t.Error("child unexpectedly inherited primary HOOK_SOCK")
	}
	if _, has := childMap[brand.Env("SESSION")]; has {
		t.Error("child unexpectedly inherited primary SESSION")
	}
}

func TestGuestExecTimeoutDeliversLateShutdownOutputAndExit124(t *testing.T) {
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	sup, _, ctlR, ctlW, cleanup := startTestGuestRunner(t, runDir)
	defer cleanup()

	resp := ctlExecReq(t, ctlR, ctlW, 1, ExecReq{
		ID: "e-grace",
		// Trap TERM, wait longer than execTimeoutWriteGrace (200ms) but less
		// than the 2s SIGTERM grace, emit shutdown output, and exit cleanly.
		Argv:      []string{"/bin/sh", "-c", "trap 'sleep 0.35; echo bye-after-term; exit 0' TERM; while true; do sleep 0.05; done"},
		Cwd:       tmp,
		TimeoutMS: 120,
	})
	if !resp.OK {
		t.Fatalf("ctl exec failed: %+v", resp.Error)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := sup.Open(ctx, link.KindExec, ExecHeader{ID: "e-grace"})
	if err != nil {
		t.Fatalf("open exec stream: %v", err)
	}
	defer st.Close()
	_ = st.CloseWrite()

	var out, errOut bytes.Buffer
	code, err := api.ReadExecStream(st, &out, &errOut)
	if err != nil {
		t.Fatalf("ReadExecStream failed: %v (out=%q err=%q)", err, out.String(), errOut.String())
	}
	if code != 124 {
		t.Fatalf("timeout exit code = %d, want 124 (out=%q err=%q)", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "bye-after-term") {
		t.Fatalf("expected late shutdown output before exit 124, got %q", out.String())
	}
}

func TestPrepareFirstSessionEnvFailureLeavesUninitializedAndChildGetsOwnGateway(t *testing.T) {
	t.Setenv("HOME", os.Getenv("HOME"))
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	runDir := filepath.Join(tmp, "run")
	for _, d := range []string{home, runDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Plant a persisted keep file whose destination in home is a directory so
	// restoreKeepFileList fails during first-start preparation.
	keepDir := filepath.Join(runDir, "keep")
	if err := os.MkdirAll(keepDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keepDir, ".bash_history"), []byte("saved\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, ".bash_history"), 0o700); err != nil {
		t.Fatal(err)
	}

	r := &runner{
		runDir: runDir,
		opts:   RunOptions{MicroVM: true},
	}
	_, perr := r.prepareSessionEnv(context.Background(), context.Background(), StartReq{
		Session:           "prim1111",
		Agent:             "claude",
		Cwd:               tmp,
		ProxyURL:          "http://127.0.0.1:3128",
		BoundSecretEnv:    "ANTHROPIC_API_KEY",
		BoundPlaceholders: []string{"ACME_TOKEN=placeholder-acme"},
		Keep:              []string{".bash_history"},
		Env:               []string{"HOME=" + home, "PATH=/usr/bin:/bin"},
	}, true, "")
	if perr == nil {
		t.Fatal("expected prepareSessionEnv to fail when keep restore fails")
	}
	r.mu.Lock()
	inited := r.initialized
	r.mu.Unlock()
	if inited {
		t.Fatal("r.initialized must stay false after failed first-start preparation")
	}

	ca, err := egress.NewSessionCA()
	if err != nil {
		t.Fatalf("NewSessionCA: %v", err)
	}
	defer ca.Close()

	// Fix the blocking directory and retry first start: must succeed and set initialized.
	if err := os.Remove(filepath.Join(home, ".bash_history")); err != nil {
		t.Fatal(err)
	}
	_, perr = r.prepareSessionEnv(context.Background(), context.Background(), StartReq{
		Session:           "prim1111",
		Agent:             "claude",
		Cwd:               tmp,
		ProxyURL:          "http://127.0.0.1:3128",
		CACertPEM:         ca.CertPEM(),
		BoundSecretEnv:    "ANTHROPIC_API_KEY",
		BoundPlaceholders: []string{"ACME_TOKEN=placeholder-acme"},
		Keep:              []string{".bash_history"},
		Env:               []string{"HOME=" + home, "PATH=/usr/bin:/bin"},
	}, true, "")
	if perr != nil {
		t.Fatalf("retried prepareSessionEnv(first): %+v", perr)
	}

	// Now spawn a different agent (codex) in the same sandbox with no
	// BoundPlaceholders: it must NOT inherit Claude's gateway vars or primary
	// placeholders, and MUST receive Codex's own gateway env, config.toml
	// chowned for the MicroVM agent user, and CODEX_CA_CERTIFICATE from the
	// retained session CA bundle.
	origFileHook := chownOpenFileForAgentHook
	t.Cleanup(func() { chownOpenFileForAgentHook = origFileHook })
	var chowned int
	chownOpenFileForAgentHook = func(*os.File) error {
		chowned++
		return nil
	}

	childEnv, perr := r.prepareSessionEnv(context.Background(), context.Background(), StartReq{
		Session:        "chld2222",
		Agent:          "codex",
		Cwd:            tmp,
		ProxyURL:       r.proxyURL,
		BoundSecretEnv: "OPENAI_API_KEY",
		Env:            []string{"TERM=xterm-256color"},
	}, false, "")
	if perr != nil {
		t.Fatalf("prepareSessionEnv(child codex): %+v", perr)
	}
	m := parseEnvSlice(childEnv)
	if !strings.Contains(m["OPENAI_BASE_URL"], "/gw/openai") {
		t.Errorf("child codex OPENAI_BASE_URL = %q, want /gw/openai", m["OPENAI_BASE_URL"])
	}
	if _, leaked := m["ANTHROPIC_BASE_URL"]; leaked {
		t.Errorf("child codex leaked primary ANTHROPIC_BASE_URL = %q", m["ANTHROPIC_BASE_URL"])
	}
	if _, leaked := m["ANTHROPIC_API_KEY"]; leaked {
		t.Errorf("child codex leaked primary ANTHROPIC_API_KEY = %q", m["ANTHROPIC_API_KEY"])
	}
	if _, leaked := m["ACME_TOKEN"]; leaked {
		t.Errorf("child codex leaked primary ACME_TOKEN = %q when BoundPlaceholders omitted", m["ACME_TOKEN"])
	}
	wantBundle := filepath.Join(runDir, "ca-bundle.pem")
	if m["CODEX_CA_CERTIFICATE"] != wantBundle {
		t.Errorf("child codex CODEX_CA_CERTIFICATE = %q, want %q", m["CODEX_CA_CERTIFICATE"], wantBundle)
	}
	if _, err := os.Stat(filepath.Join(home, ".codex", "config.toml")); err != nil {
		t.Errorf("child codex config.toml not written: %v", err)
	}
	if chowned == 0 {
		t.Error("expected child codex config.toml to be chowned in MicroVM mode")
	}

	// An explicit child BoundPlaceholders list is still applied.
	childWithPH, perr := r.prepareSessionEnv(context.Background(), context.Background(), StartReq{
		Session:           "chld3333",
		Agent:             "codex",
		Cwd:               tmp,
		ProxyURL:          r.proxyURL,
		SubscriptionRoute: "chatgpt",
		BoundPlaceholders: []string{"ACME_TOKEN=placeholder-acme"},
		Env:               []string{"TERM=xterm-256color"},
	}, false, "")
	if perr != nil {
		t.Fatalf("prepareSessionEnv(child codex subscription): %+v", perr)
	}
	m2 := parseEnvSlice(childWithPH)
	if m2["ACME_TOKEN"] != "placeholder-acme" {
		t.Errorf("explicit child ACME_TOKEN = %q, want placeholder-acme", m2["ACME_TOKEN"])
	}
	if _, leaked := m2["OPENAI_BASE_URL"]; leaked {
		t.Errorf("subscription child leaked OPENAI_BASE_URL = %q", m2["OPENAI_BASE_URL"])
	}
}
