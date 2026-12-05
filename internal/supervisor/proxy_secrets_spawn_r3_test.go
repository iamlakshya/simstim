package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestUploadAndExecKeepBoundedWriteDeadlineAndGuardNilLink(t *testing.T) {
	t.Run("oversized_upload_response_is_write_bounded", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		sup := &Supervisor{
			id:                   "upl12345",
			writeTimeoutOverride: 40 * time.Millisecond,
			idleTimeoutOverride:  time.Second,
			log:                  slog.New(slog.DiscardHandler),
			sessions:             map[string]*sandboxSession{"upl12345": {id: "upl12345", m: &host.Manifest{ID: "upl12345"}}},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			dw := &boundedConnWriter{conn: c1, timeout: sup.writeTimeout()}
			dw.enabled.Store(true)
			sup.serveTrustedConn("upl12345", c1, bufio.NewReader(c1), dw, proto.NewWriter(dw))
		}()

		// Send an oversized TUploadBegin and intentionally never read the reply.
		w := proto.NewWriter(c2)
		if err := w.WriteJSON(proto.TUploadBegin, proto.UploadBegin{ID: 1, Name: "huge.bin", Size: host.MaxUpload + 1}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("handleUpload blocked indefinitely writing error response to stalled peer")
		}
	})

	t.Run("upload_with_nil_link_returns_error_without_panic", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		sup := &Supervisor{
			id:                   "upl22345",
			writeTimeoutOverride: 200 * time.Millisecond,
			idleTimeoutOverride:  time.Second,
			log:                  slog.New(slog.DiscardHandler),
			sessions:             map[string]*sandboxSession{"upl22345": {id: "upl22345", m: &host.Manifest{ID: "upl22345"}}},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			dw := &boundedConnWriter{conn: c1, timeout: sup.writeTimeout()}
			dw.enabled.Store(true)
			sup.serveTrustedConn("upl22345", c1, bufio.NewReader(c1), dw, proto.NewWriter(dw))
		}()

		w := proto.NewWriter(c2)
		r := bufio.NewReader(c2)
		if err := w.WriteJSON(proto.TUploadBegin, proto.UploadBegin{ID: 7, Name: "a.txt", Size: 4}); err != nil {
			t.Fatal(err)
		}
		f, err := proto.Read(r)
		if err != nil || f.Type != proto.TResponse {
			t.Fatalf("read response: f=%+v err=%v", f, err)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatal(err)
		}
		if resp.OK || resp.Error == nil || resp.Error.Code != "sandbox_stopped" {
			t.Fatalf("upload with nil link resp = %+v, want sandbox_stopped error", resp)
		}
		<-done
	})

	t.Run("exec_initial_error_response_is_write_bounded", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		sup := &Supervisor{
			id:                   "exc12345",
			writeTimeoutOverride: 40 * time.Millisecond,
			idleTimeoutOverride:  time.Second,
			log:                  slog.New(slog.DiscardHandler),
			sessions:             map[string]*sandboxSession{"exc12345": {id: "exc12345", m: &host.Manifest{ID: "exc12345"}}},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			dw := &boundedConnWriter{conn: c1, timeout: sup.writeTimeout()}
			dw.enabled.Store(true)
			sup.serveTrustedConn("exc12345", c1, bufio.NewReader(c1), dw, proto.NewWriter(dw))
		}()

		// Send invalid OpExec (empty argv) and intentionally never read the error reply.
		w := proto.NewWriter(c2)
		if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: api.OpExec, Args: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("handleExecConn blocked indefinitely writing error response to stalled peer")
		}
	})

	t.Run("exec_resolves_child_cwd_audit_and_drains_after_guest_eof", func(t *testing.T) {
		origDrain := bridgeDrainGrace
		bridgeDrainGrace = 40 * time.Millisecond
		t.Cleanup(func() { bridgeDrainGrace = origDrain })

		tmp := testhome.TempDir(t, "exch-")
		t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "st"))
		t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rn"))

		const primID, childID = "prim2345", "chld2345"
		if err := paths.EnsurePrivateDir(paths.SessionDir(primID)); err != nil {
			t.Fatal(err)
		}
		aud, err := openAuditLog(paths.AuditLog(primID))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = aud.Close() })

		supSide, guestSide := net.Pipe()
		supLink := link.New(supSide, link.Supervisor, link.Options{})
		guestLink := link.New(guestSide, link.Guest, link.Options{})
		t.Cleanup(func() {
			_ = supLink.Close()
			_ = guestLink.Close()
		})

		gotExecReqCh := make(chan guest.ExecReq, 1)
		go func() {
			// Accept ctl stream and answer one exec request, then accept the KindExec stream and close it immediately.
			ctlSt, err := guestLink.Accept(context.Background())
			if err != nil {
				return
			}
			defer func() { _ = ctlSt.Close() }()
			f, err := proto.Read(bufio.NewReader(ctlSt))
			if err != nil {
				return
			}
			var req proto.Request
			if err := json.Unmarshal(f.Payload, &req); err != nil {
				return
			}
			var er guest.ExecReq
			_ = json.Unmarshal(req.Args, &er)
			gotExecReqCh <- er
			_ = proto.NewWriter(ctlSt).WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})

			execSt, err := guestLink.Accept(context.Background())
			if err != nil {
				return
			}
			_, _ = io.WriteString(execSt, "done\n")
			_ = execSt.Close()
		}()

		ctlCtx, ctlCancel := context.WithTimeout(context.Background(), 2*time.Second)
		ctlSt, err := supLink.Open(ctlCtx, link.KindCtl, nil)
		ctlCancel()
		if err != nil {
			t.Fatalf("open ctl: %v", err)
		}
		t.Cleanup(func() { _ = ctlSt.Close() })

		sup := &Supervisor{
			id:      primID,
			m:       &host.Manifest{ID: primID, Cwd: "/work/primary"},
			log:     slog.New(slog.DiscardHandler),
			audit:   aud,
			link:    supLink,
			ctl:     ctlSt,
			ctlW:    proto.NewWriter(ctlSt),
			pending: map[uint64]ctlPending{},
			doneCh:  make(chan struct{}),
			sessions: map[string]*sandboxSession{
				primID:  {id: primID, m: &host.Manifest{ID: primID, Cwd: "/work/primary"}},
				childID: {id: childID, m: &host.Manifest{ID: childID, SandboxOf: primID, Cwd: "/work/child"}},
			},
		}
		go func() {
			r := bufio.NewReader(ctlSt)
			for {
				f, err := proto.Read(r)
				if err != nil {
					return
				}
				if f.Type == proto.TResponse {
					var resp proto.Response
					if json.Unmarshal(f.Payload, &resp) == nil {
						sup.ctlMu.Lock()
						if p, ok := sup.pending[resp.ID]; ok {
							delete(sup.pending, resp.ID)
							p.ch <- resp
						}
						sup.ctlMu.Unlock()
					}
				}
			}
		}()

		// 1. Unknown session ID is rejected by resolveStreamSession.
		var badBuf bytes.Buffer
		badArgs, _ := json.Marshal(api.ExecArgs{ID: "ghost234", Argv: []string{"pwd"}})
		sup.handleExecConn(primID, nil, nil, proto.NewWriter(&badBuf), proto.Request{ID: 1, Op: api.OpExec, Args: badArgs})
		if resp := readSingleProtoResp(t, &badBuf); resp.OK || resp.Error == nil || resp.Error.Code != "not_found" {
			t.Fatalf("exec unknown session = %+v, want not_found", resp)
		}

		// 2. Child session exec defaults Cwd to child manifest, audits under childID,
		// and finishes after guest EOF even when the client leaves stdin open.
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		execDone := make(chan struct{})
		go func() {
			defer close(execDone)
			args, _ := json.Marshal(api.ExecArgs{ID: childID, Argv: []string{"pwd"}})
			sup.handleExecConn(primID, c1, bufio.NewReader(c1), proto.NewWriter(c1), proto.Request{ID: 2, Op: api.OpExec, Args: args})
		}()

		cliR := bufio.NewReader(c2)
		f, err := proto.Read(cliR)
		if err != nil || f.Type != proto.TResponse {
			t.Fatalf("read exec response: f=%+v err=%v", f, err)
		}
		var okResp proto.Response
		if err := json.Unmarshal(f.Payload, &okResp); err != nil || !okResp.OK {
			t.Fatalf("exec response = %+v (err=%v), want OK", okResp, err)
		}

		// Accept client-side bridge stream and leave it open (never closing stdin).
		cliLink := link.New(&bufferedConn{Conn: c2, r: cliR}, link.Guest, link.Options{AllowVersionMismatch: true})
		defer func() { _ = cliLink.Close() }()
		cliSt, err := cliLink.Accept(context.Background())
		if err != nil {
			t.Fatalf("cliLink.Accept: %v", err)
		}
		out, _ := io.ReadAll(cliSt)
		if string(out) != "done\n" {
			t.Fatalf("exec output = %q, want %q", string(out), "done\n")
		}

		select {
		case <-execDone:
		case <-time.After(time.Second):
			t.Fatal("handleExecConn stayed blocked with open client stdin after guest EOF")
		}

		gotReq := <-gotExecReqCh
		if gotReq.Cwd != "/work/child" {
			t.Fatalf("guest ExecReq.Cwd = %q, want /work/child", gotReq.Cwd)
		}
		audBytes, err := os.ReadFile(paths.AuditLog(primID))
		if err != nil || !strings.Contains(string(audBytes), `"session":"`+childID+`"`) {
			t.Fatalf("audit log missing child session %q: (%q, %v)", childID, audBytes, err)
		}
	})
}

func TestReadSecretsSilentRejectedPeerReturnsPromptly(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	sup := &Supervisor{
		id:        "secr2345",
		peerCheck: true, // net.Pipe is not a UnixConn -> fullPeer returns false
		log:       slog.New(slog.DiscardHandler),
	}

	dl := time.Now().Add(2 * time.Second)
	done := make(chan error, 1)
	go func() {
		_, err := sup.readSecrets(c1, []string{"API_KEY"}, dl)
		done <- err
	}()

	w := proto.NewWriter(c2)
	r := bufio.NewReader(c2)
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client",
	}); err != nil {
		t.Fatal(err)
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		t.Fatalf("read server hello: f=%+v err=%v", f, err)
	}
	// Sit silent (send no request frame): readSecrets must write TError and return promptly.
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.TError {
		t.Fatalf("expected immediate TError for rejected peer, got f=%+v err=%v", f, err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("readSecrets accepted rejected peer")
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("readSecrets waited for a post-hello frame from rejected peer")
	}
}

func TestConcurrentFailedRenamesPreserveOriginalNameAndStrictSaveRejectsStopped(t *testing.T) {
	sb := &wedgedStopSandbox{done: make(chan struct{})}
	close(sb.done)
	const id = "rnm12345"
	sup := newMinimalStopSupervisor(t, id, sb)
	sup.m.Name = "orig"
	if err := sup.m.Save(); err != nil {
		t.Fatal(err)
	}

	// Block manifest saves by replacing manifest.json with a directory.
	mPath := paths.Manifest(id)
	if err := os.Remove(mPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(mPath, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(mPath) })

	sup.saveMu.Lock()
	var wg sync.WaitGroup
	var outA, outB bytes.Buffer
	wg.Add(2)
	go func() {
		defer wg.Done()
		sup.handleRename(id, proto.NewWriter(&outA), proto.Request{ID: 1, Op: api.OpRename, Args: json.RawMessage(`{"name":"alpha"}`)})
	}()
	go func() {
		defer wg.Done()
		sup.handleRename(id, proto.NewWriter(&outB), proto.Request{ID: 2, Op: api.OpRename, Args: json.RawMessage(`{"name":"beta"}`)})
	}()
	time.Sleep(30 * time.Millisecond)
	sup.saveMu.Unlock()
	wg.Wait()

	sup.mu.Lock()
	gotName := sup.m.Name
	sup.mu.Unlock()
	if gotName != "orig" {
		t.Fatalf("after two concurrent failed renames, m.Name = %q, want %q", gotName, "orig")
	}

	// saveChildStrict must return an error when the child has ended or supervisor is stopping.
	const childID = "rnm22345"
	childM := &host.Manifest{Schema: 1, ID: childID, SandboxOf: id, Name: "child", Agent: host.AgentInfo{Kind: "shell"}}
	sup.sessions[childID] = &sandboxSession{id: childID, m: childM, ended: true}
	if err := sup.saveChildStrict(childID); err == nil {
		t.Fatal("saveChildStrict succeeded on ended child, want error")
	}
	sup.mu.Lock()
	sup.stopping = true
	sup.mu.Unlock()
	if err := sup.saveStrict(); err == nil {
		t.Fatal("saveStrict succeeded while supervisor is stopping, want error")
	}
}

func TestSplitAndArmSecretsReportsUnarmedClassifierKeyAndRemembersOAuthTokens(t *testing.T) {
	t.Run("unarmed_classifier_only_key_reported_as_missing", func(t *testing.T) {
		sb := &wedgedStopSandbox{done: make(chan struct{})}
		close(sb.done)
		sup := newMinimalStopSupervisor(t, "cls12345", sb)
		sup.m.Wall.ClassifierKey = "JUDGE_KEY"
		sup.egress = nil

		_, missing, err := sup.splitAndArmSecrets([]string{"JUDGE_KEY"}, map[string]api.Secret{
			"JUDGE_KEY": "judge-secret-value-12345",
		})
		if err == nil {
			t.Fatal("splitAndArmSecrets returned nil error for unarmed classifier-only key")
		}
		if !slices.Equal(missing, []string{"JUDGE_KEY"}) {
			t.Fatalf("missing = %v, want [JUDGE_KEY]", missing)
		}
	})

	t.Run("bound_oauth_tokens_added_to_secret_redaction_rules", func(t *testing.T) {
		sb := &wedgedStopSandbox{done: make(chan struct{})}
		close(sb.done)
		sup := newMinimalStopSupervisor(t, "oau12345", sb)
		const subSecret = "CODEX_AUTH_JSON"
		_, sub, ok := agents.FindSubscriptionGatewayBySecret(subSecret)
		if !ok || sub == nil || sub.AuthFormat != egress.AuthFormatCodexChatGPT {
			t.Skip("no Codex ChatGPT subscription gateway defined in agent table")
		}
		sup.m.Agent.Kind = "codex"
		sup.m.Wall.BoundSecrets = []api.SecretBind{{
			Name:   subSecret,
			Hosts:  []string{"chatgpt.com"},
			Header: "Authorization",
			Format: "Bearer {value}",
			Route:  "chatgpt",
		}}

		accessTok := "eyJhbGciOiJSUzI1NiJ9.access-token-secret-xyz123"
		refreshTok := "rt-refresh-token-secret-abc987654"
		idTok := "eyJhbGciOiJSUzI1NiJ9.id-token-secret-uvw456"
		rawJSON := `{"auth_mode":"chatgpt","tokens":{"access_token":"` + accessTok + `","refresh_token":"` + refreshTok + `","id_token":"` + idTok + `","account_id":"acct-1"}}`

		// Even though s.egress == nil causes armEgressCredentials to fail,
		// splitAndArmSecrets must still remember every parsed OAuth token for redaction.
		_, _, _ = sup.splitAndArmSecrets([]string{subSecret}, map[string]api.Secret{
			subSecret: api.Secret(rawJSON),
		})
		redacted := sup.redactText("leaked " + accessTok + " and " + refreshTok + " and " + idTok)
		for _, tok := range []string{accessTok, refreshTok, idTok} {
			if strings.Contains(redacted, tok) {
				t.Errorf("OAuth token %q escaped redaction: %q", tok, redacted)
			}
		}
	})
}

func TestZeroPrivateKeyZeroesRSAPrecomputedCRTValues(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	key.Precompute()
	if key.Precomputed.Dp == nil || key.Precomputed.Dp.Sign() == 0 ||
		key.Precomputed.Dq == nil || key.Precomputed.Dq.Sign() == 0 ||
		key.Precomputed.Qinv == nil || key.Precomputed.Qinv.Sign() == 0 {
		t.Fatal("expected non-zero RSA precomputed CRT values before zeroPrivateKey")
	}

	dpBits := key.Precomputed.Dp.Bits()
	dqBits := key.Precomputed.Dq.Bits()
	qinvBits := key.Precomputed.Qinv.Bits()

	zeroPrivateKey(key)

	if key.D.Sign() != 0 {
		t.Fatal("RSA D not zeroed")
	}
	for i, p := range key.Primes {
		if p.Sign() != 0 {
			t.Fatalf("RSA Primes[%d] not zeroed", i)
		}
	}
	for name, bits := range map[string][]uint{"Dp": convertWords(dpBits), "Dq": convertWords(dqBits), "Qinv": convertWords(qinvBits)} {
		for _, w := range bits {
			if w != 0 {
				t.Fatalf("RSA Precomputed.%s backing word not zeroed", name)
			}
		}
	}
}

func convertWords[W ~uint](in []W) []uint {
	out := make([]uint, len(in))
	for i, v := range in {
		out[i] = uint(v)
	}
	return out
}

func TestRollbackCommittedChildRetainsTrackingOnKillFailureAndRecordExtraAgentUsesSaveOrMarkDirty(t *testing.T) {
	home := testhome.TempDir(t, "rbk-")
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", home)

	sb := &wedgedStopSandbox{done: make(chan struct{})}
	close(sb.done)
	const id = "rbk12345"
	const childID = "rbk22345"
	sup := newMinimalStopSupervisor(t, id, sb)

	supConn, guestConn := net.Pipe()
	supLink := link.New(supConn, link.Supervisor, link.Options{})
	guestLink := link.New(guestConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supLink.Close()
		_ = guestLink.Close()
	})

	var killOKMu sync.Mutex
	killOK := false
	go func() {
		st, err := guestLink.Accept(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		r := bufio.NewReader(st)
		w := proto.NewWriter(st)
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			if f.Type != proto.TRequest {
				continue
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			killOKMu.Lock()
			ok := killOK
			killOKMu.Unlock()
			if ok {
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
			} else {
				_ = w.WriteJSON(proto.TResponse, proto.Response{
					ID:    req.ID,
					OK:    false,
					Error: &proto.Error{Code: "kill_failed", Message: "guest child busy"},
				})
			}
		}
	}()

	ctl, err := supLink.Open(context.Background(), link.KindCtl, nil)
	if err != nil {
		t.Fatal(err)
	}
	sup.link = supLink
	sup.ctl = ctl
	sup.ctlW = proto.NewWriter(ctl)
	sup.wg.Add(1)
	go sup.ctlReadLoop()
	t.Cleanup(func() {
		_ = supLink.Close()
		sup.wg.Wait()
	})

	sock := paths.Socket(childID)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := host.ListenPrivate(sock, "child rollback test socket")
	if err != nil {
		t.Fatal(err)
	}
	child := &sandboxSession{
		id:       childID,
		m:        &host.Manifest{Schema: 1, ID: childID, SandboxOf: id, Name: "child"},
		ln:       ln,
		starting: true,
	}
	sup.sessions[childID] = child

	// 1. When guest kill_session refuses, rollback must return an error and retain tracking + socket.
	if err := sup.rollbackCommittedChild(childID, child, sock, ln); err == nil {
		t.Fatal("rollbackCommittedChild succeeded when kill_session returned !OK")
	}
	sup.mu.Lock()
	retained := sup.sessions[childID]
	starting := child.starting
	sup.mu.Unlock()
	if retained != child || starting {
		t.Fatalf("failed rollback dropped tracking or left starting=true: retained=%v starting=%v", retained == child, starting)
	}
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("failed rollback removed child socket: %v", err)
	}

	// 2. When guest kill_session succeeds, rollback clears tracking and closes/removes socket.
	killOKMu.Lock()
	killOK = true
	killOKMu.Unlock()
	if err := sup.rollbackCommittedChild(childID, child, sock, ln); err != nil {
		t.Fatalf("rollbackCommittedChild retry failed: %v", err)
	}
	sup.mu.Lock()
	after := sup.sessions[childID]
	sup.mu.Unlock()
	if after != nil {
		t.Fatal("successful rollback left child in s.sessions")
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("successful rollback left child socket on disk: %v", err)
	}

	// 3. recordExtraAgent leaves s.dirty == false on successful save (uses saveOrMarkDirty).
	sup.recordExtraAgent("codex")
	sup.mu.Lock()
	dirtyAfter := sup.dirty
	extra := slices.Clone(sup.m.Wall.ExtraAgents)
	sup.mu.Unlock()
	if dirtyAfter {
		t.Fatal("recordExtraAgent left s.dirty=true after successful save")
	}
	if !slices.Contains(extra, "codex") {
		t.Fatalf("ExtraAgents = %v, want codex", extra)
	}

	// 4. When shutdown races commitSpawnedChild and rollback kill_session fails,
	// pending entry and listener stay registered for final manifest handling and
	// closeChildSockets (R4 #4).
	const raceID = "rbk32345"
	raceSock := paths.Socket(raceID)
	raceLn, err := host.ListenPrivate(raceSock, "race child rollback test socket")
	if err != nil {
		t.Fatal(err)
	}
	racePending := &sandboxSession{
		id:       raceID,
		m:        &host.Manifest{Schema: 1, ID: raceID, SandboxOf: id, Name: "race-child"},
		starting: true,
	}
	sup.mu.Lock()
	sup.sessions[raceID] = racePending
	sup.stopping = true
	sup.mu.Unlock()
	killOKMu.Lock()
	killOK = false
	killOKMu.Unlock()

	_, rbErr, ok := sup.commitSpawnedChild(
		racePending,
		host.Manifest{Schema: 1, ID: raceID, SandboxOf: id, Name: "race-child", Agent: host.AgentInfo{Kind: "shell"}},
		raceSock,
		raceLn,
		guest.SpawnResp{PID: 7777, Cols: 80, Rows: 24},
		"session-rbk.service",
	)
	if ok || rbErr == nil {
		t.Fatalf("commitSpawnedChild during stopping with failed rollback = (ok=%v, rbErr=%v), want (false, err)", ok, rbErr)
	}
	sup.mu.Lock()
	gotRace := sup.sessions[raceID]
	gotRaceStarting := racePending.starting
	gotRaceAgentPID := racePending.m.Run.AgentPID
	gotRaceLn := racePending.ln
	childCopies := sup.finalizeChildrenUnconfirmedLocked("stop unconfirmed", time.Now().UTC())
	sup.mu.Unlock()
	if gotRace != racePending || gotRaceStarting || gotRaceAgentPID != 7777 || gotRaceLn != raceLn {
		t.Fatalf("retained race child = (tracked=%v starting=%v pid=%d lnMatch=%v), want tracked/false/7777/true",
			gotRace == racePending, gotRaceStarting, gotRaceAgentPID, gotRaceLn == raceLn)
	}
	if len(childCopies) != 1 || childCopies[0].ID != raceID {
		t.Fatalf("finalizeChildrenUnconfirmedLocked copies = %+v, want [%s]", childCopies, raceID)
	}
	sup.closeChildSockets()
	if _, err := raceLn.Accept(); err == nil {
		t.Fatal("closeChildSockets did not close retained race child listener")
	}
	if _, err := os.Stat(raceSock); !os.IsNotExist(err) {
		t.Fatalf("closeChildSockets left race child socket on disk: %v", err)
	}

	// 5. If child sockets were already closed before rollback failed, retainFailedRollbackChild
	// closes the late listener immediately instead of leaking it.
	const lateID = "rbk42345"
	lateSock := paths.Socket(lateID)
	lateLn, err := host.ListenPrivate(lateSock, "late child rollback test socket")
	if err != nil {
		t.Fatal(err)
	}
	latePending := &sandboxSession{
		id:       lateID,
		m:        &host.Manifest{Schema: 1, ID: lateID, SandboxOf: id, Name: "late-child"},
		starting: true,
	}
	sup.mu.Lock()
	sup.sessions[lateID] = latePending
	sup.mu.Unlock()
	if _, lateErr, lateOK := sup.commitSpawnedChild(
		latePending,
		host.Manifest{Schema: 1, ID: lateID, SandboxOf: id, Name: "late-child"},
		lateSock,
		lateLn,
		guest.SpawnResp{PID: 8888},
		"session-rbk.service",
	); lateOK || lateErr == nil {
		t.Fatalf("late commitSpawnedChild = (ok=%v, err=%v), want (false, err)", lateOK, lateErr)
	}
	if _, err := lateLn.Accept(); err == nil {
		t.Fatal("late listener leaked open after closeChildSockets already ran")
	}
	if _, err := os.Stat(lateSock); !os.IsNotExist(err) {
		t.Fatalf("late socket left on disk after unlink close: %v", err)
	}

	// 6. When rollback kill_session succeeds during stopping, entry and listener are cleaned up.
	const cleanID = "rbk52345"
	cleanSock := paths.Socket(cleanID)
	cleanLn, err := host.ListenPrivate(cleanSock, "clean race child test socket")
	if err != nil {
		t.Fatal(err)
	}
	cleanPending := &sandboxSession{
		id:       cleanID,
		m:        &host.Manifest{Schema: 1, ID: cleanID, SandboxOf: id, Name: "clean-child"},
		starting: true,
	}
	sup.mu.Lock()
	sup.sessions[cleanID] = cleanPending
	sup.mu.Unlock()
	killOKMu.Lock()
	killOK = true
	killOKMu.Unlock()
	if _, cleanErr, cleanOK := sup.commitSpawnedChild(
		cleanPending,
		host.Manifest{Schema: 1, ID: cleanID, SandboxOf: id, Name: "clean-child"},
		cleanSock,
		cleanLn,
		guest.SpawnResp{PID: 9999},
		"session-rbk.service",
	); cleanOK || cleanErr != nil {
		t.Fatalf("clean shutdown rollback commitSpawnedChild = (ok=%v, err=%v), want (false, nil)", cleanOK, cleanErr)
	}
	sup.mu.Lock()
	_, stillTracked := sup.sessions[cleanID]
	sup.mu.Unlock()
	if stillTracked {
		t.Fatal("successful shutdown rollback left child in s.sessions")
	}
	if _, err := cleanLn.Accept(); err == nil {
		t.Fatal("successful shutdown rollback left listener open")
	}
}
