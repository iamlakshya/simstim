package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestIsSafeBundleRefRejectsControlAndBidi(t *testing.T) {
	good := []string{
		"refs/heads/main",
		"refs/test/pull-snap-01234567",
	}
	for _, ref := range good {
		if !isSafeBundleRef(ref) {
			t.Errorf("isSafeBundleRef(%q) = false, want true", ref)
		}
	}
	bad := []string{
		"heads/main",
		"refs/",
		"refs/heads/a..b",
		"refs/heads/topic.lock",
		"refs/heads/topic@{old",
		"refs/heads/a//b",
		"refs/heads/main/",
		"refs/heads/.hidden",
		"refs/heads/trailing.",
		"refs/heads/a\x1b[31mb",
		"refs/heads/a\x7fb",
		"refs/heads/a\u202eb",
		"refs/heads/a\u200bb",
		"refs/heads/a\x01b",
	}
	for _, ref := range bad {
		if isSafeBundleRef(ref) {
			t.Errorf("isSafeBundleRef(%q) = true, want false", ref)
		}
	}
}

// TestStreamBundleFromLinkEnforcesContextDeadline verifies that a stalled guest
// header or mid-bundle stall unblocks promptly when ctx expires (Codex #7).
func TestStreamBundleFromLinkEnforcesContextDeadline(t *testing.T) {
	t.Run("stalled_header", func(t *testing.T) {
		supConn, guestConn := net.Pipe()
		supSess := link.New(supConn, link.Supervisor, link.Options{})
		guestSess := link.New(guestConn, link.Guest, link.Options{})
		t.Cleanup(func() {
			_ = supSess.Close()
			_ = guestSess.Close()
		})

		accepted := make(chan *link.Stream, 1)
		go func() {
			st, err := guestSess.Accept(context.Background())
			if err == nil {
				accepted <- st
			}
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		m := &host.Manifest{ID: "pdl12345", Cwd: "/work/repo"}
		var out bytes.Buffer
		start := time.Now()
		res, err := streamBundleFromLink(ctx, supSess, m, m.ID, api.PullBundleArgs{}, &out)
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("streamBundleFromLink stalled for %v on missing header", elapsed)
		}
		if err != nil {
			t.Fatalf("unexpected transport err: %v", err)
		}
		if res.ErrCode != "timeout" {
			t.Fatalf("res.ErrCode = %q, want timeout (out=%q)", res.ErrCode, out.String())
		}
		select {
		case st := <-accepted:
			_ = st.Close()
		case <-time.After(time.Second):
		}
	})

	t.Run("stalled_payload", func(t *testing.T) {
		supConn, guestConn := net.Pipe()
		supSess := link.New(supConn, link.Supervisor, link.Options{})
		guestSess := link.New(guestConn, link.Guest, link.Options{})
		t.Cleanup(func() {
			_ = supSess.Close()
			_ = guestSess.Close()
		})

		go func() {
			st, err := guestSess.Accept(context.Background())
			if err != nil {
				return
			}
			defer st.Close()
			hdr := api.PullBundleHeader{
				Repo: &api.RepoInfo{Root: "/work/repo", Main: "/work/repo", Branch: "main"},
				Head: strings.Repeat("a", 40),
				Size: 1024,
			}
			b, _ := json.Marshal(hdr)
			_, _ = st.Write(append(b, '\n'))
			_, _ = st.Write([]byte("partial"))
			// Stall without sending remaining bytes until session closes.
			<-guestSess.Done()
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		m := &host.Manifest{ID: "pdl22345", Cwd: "/work/repo"}
		var out bytes.Buffer
		start := time.Now()
		res, err := streamBundleFromLink(ctx, supSess, m, m.ID, api.PullBundleArgs{}, &out)
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("streamBundleFromLink stalled for %v on mid-payload hang", elapsed)
		}
		if err == nil {
			t.Fatalf("expected error on stalled payload, got nil (res=%+v)", res)
		}
		if res.ErrCode == "" {
			t.Fatalf("expected non-empty ErrCode on stalled payload, got %+v", res)
		}
	})
}

// TestStreamAndPullRoutingTargetsChildSession verifies that sftp, ssh.exec, and
// pull.bundle route to the requested child session (and reject unknown IDs)
// while auditing the target session and pull_failed on failure (Agy #2, #13 / Codex #3).
func TestStreamAndPullRoutingTargetsChildSession(t *testing.T) {
	home := testhome.TempDir(t, "rtch-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const primaryID = "rpri2345"
	const childID = "rchd2345"
	supConn, guestConn := net.Pipe()
	supLink := link.New(supConn, link.Supervisor, link.Options{})
	guestLink := link.New(guestConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supLink.Close()
		_ = guestLink.Close()
	})

	auditPath := paths.AuditLog(primaryID)
	aud, err := openAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	primaryM := &host.Manifest{
		ID:   primaryID,
		Name: "primary",
		Cwd:  "/work/primary",
		Wall: &host.WallRecord{Level: "process", Driver: "plain"},
	}
	childM := &host.Manifest{
		ID:        childID,
		Name:      "child",
		SandboxOf: primaryID,
		Cwd:       "/work/child",
		Wall:      &host.WallRecord{Level: "process", Driver: "plain"},
	}
	sup := &Supervisor{
		id:    primaryID,
		log:   slog.New(slog.DiscardHandler),
		m:     primaryM,
		link:  supLink,
		audit: aud,
		sessions: map[string]*sandboxSession{
			primaryID: {id: primaryID, m: primaryM},
			childID:   {id: childID, m: childM},
		},
	}

	type gotHeader struct {
		kind    link.Kind
		session string
		workDir string
	}
	gotCh := make(chan gotHeader, 4)
	go func() {
		for {
			st, err := guestLink.Accept(context.Background())
			if err != nil {
				return
			}
			switch st.Kind() {
			case link.KindSFTP:
				var h guest.SFTPHeader
				_ = st.Header(&h)
				gotCh <- gotHeader{kind: st.Kind(), session: h.Session}
				_ = st.Close()
			case link.KindExec:
				var h guest.ExecHeader
				_ = st.Header(&h)
				gotCh <- gotHeader{kind: st.Kind(), session: h.Session}
				_ = st.Close()
			case link.KindBundle:
				var h guest.BundleHeader
				_ = st.Header(&h)
				gotCh <- gotHeader{kind: st.Kind(), session: h.Session, workDir: h.WorkDir}
				// Reply with a semantic error to verify pull_failed audit.
				errHdr := api.PullBundleHeader{
					Error: &struct {
						Code    string `json:"code"`
						Message string `json:"message"`
						Hint    string `json:"hint,omitempty"`
					}{Code: "detached_head", Message: "detached", Hint: "checkout a branch"},
				}
				b, _ := json.Marshal(errHdr)
				_, _ = st.Write(append(b, '\n'))
				_ = st.Close()
			default:
				_ = st.Close()
			}
		}
	}()

	// 1. Unknown session ID in OpSFTP must fail with not_found.
	srvC, cliC := net.Pipe()
	rawBad, _ := json.Marshal(api.SessionStreamArgs{ID: "missing2"})
	done := make(chan bool, 1)
	go func() {
		done <- sup.handleStreamRequest(primaryID, srvC, bufio.NewReader(srvC), proto.NewWriter(srvC), proto.Request{
			ID: 1, Op: api.OpSFTP, Args: rawBad,
		})
	}()
	f, err := proto.Read(bufio.NewReader(cliC))
	if err != nil {
		t.Fatalf("read unknown-id response: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.Error == nil || resp.Error.Code != "not_found" {
		t.Fatalf("unknown sftp target = %+v, want not_found", resp)
	}
	_ = cliC.Close()
	_ = srvC.Close()
	<-done

	// 2. OpSFTP on primary socket with child ID routes SFTPHeader.Session to childID.
	srvC, cliC = net.Pipe()
	rawChild, _ := json.Marshal(api.SessionStreamArgs{ID: childID})
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		_ = sup.handleStreamRequest(primaryID, srvC, bufio.NewReader(srvC), proto.NewWriter(srvC), proto.Request{
			ID: 2, Op: api.OpSFTP, Args: rawChild,
		})
		_ = srvC.Close()
	}()
	cliR := bufio.NewReader(cliC)
	f, err = proto.Read(cliR)
	if err != nil {
		t.Fatal(err)
	}
	resp = proto.Response{}
	_ = json.Unmarshal(f.Payload, &resp)
	if !resp.OK {
		t.Fatalf("child sftp response = %+v, want OK", resp)
	}
	peerLink := link.New(&bufferedConn{Conn: cliC, r: cliR}, link.Guest, link.Options{
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	if st, err := peerLink.Accept(context.Background()); err == nil {
		_ = st.Close()
	}
	_ = peerLink.Close()
	_ = cliC.Close()
	<-done2

	got := <-gotCh
	if got.kind != link.KindSFTP || got.session != childID {
		t.Fatalf("guest SFTP header = %+v, want session %q", got, childID)
	}

	// 3. OpSSHExec on primary socket with child ID routes ExecHeader.Session to childID.
	srvC, cliC = net.Pipe()
	rawExec, _ := json.Marshal(api.SSHExecStreamArgs{ID: childID, Exec: api.SSHExecArgs{Command: "pwd"}})
	done3 := make(chan struct{})
	go func() {
		defer close(done3)
		_ = sup.handleStreamRequest(primaryID, srvC, bufio.NewReader(srvC), proto.NewWriter(srvC), proto.Request{
			ID: 3, Op: api.OpSSHExec, Args: rawExec,
		})
		_ = srvC.Close()
	}()
	cliR = bufio.NewReader(cliC)
	f, err = proto.Read(cliR)
	if err != nil {
		t.Fatal(err)
	}
	resp = proto.Response{}
	_ = json.Unmarshal(f.Payload, &resp)
	if !resp.OK {
		t.Fatalf("child ssh.exec response = %+v, want OK", resp)
	}
	peerLink = link.New(&bufferedConn{Conn: cliC, r: cliR}, link.Guest, link.Options{
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	if st, err := peerLink.Accept(context.Background()); err == nil {
		_ = st.Close()
	}
	_ = peerLink.Close()
	_ = cliC.Close()
	<-done3

	got = <-gotCh
	if got.kind != link.KindExec || got.session != childID {
		t.Fatalf("guest Exec header = %+v, want session %q", got, childID)
	}

	// 4. pull.bundle on child socket routes BundleHeader to childID & child Cwd,
	// and audits pull_failed when guest returns a semantic error.
	srvC, cliC = net.Pipe()
	done4 := make(chan struct{})
	go func() {
		defer close(done4)
		_ = sup.handleStreamRequest(childID, srvC, bufio.NewReader(srvC), proto.NewWriter(srvC), proto.Request{
			ID: 4, Op: "pull.bundle", Args: []byte(`{}`),
		})
		_ = srvC.Close()
	}()
	cliR = bufio.NewReader(cliC)
	f, err = proto.Read(cliR)
	if err != nil {
		t.Fatal(err)
	}
	resp = proto.Response{}
	_ = json.Unmarshal(f.Payload, &resp)
	if !resp.OK {
		t.Fatalf("child pull.bundle response = %+v, want OK", resp)
	}
	_, _ = io.ReadAll(cliR)
	_ = cliC.Close()
	<-done4

	got = <-gotCh
	if got.kind != link.KindBundle || got.session != childID || got.workDir != "/work/child" {
		t.Fatalf("guest Bundle header = %+v, want session %q workDir /work/child", got, childID)
	}

	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	auditText := string(auditBytes)
	for _, want := range []string{
		`"event":"sftp_open","session":"` + childID + `"`,
		`"event":"exec_open","session":"` + childID + `"`,
		`"event":"pull_failed","session":"` + childID + `"`,
	} {
		if !strings.Contains(auditText, want) {
			t.Errorf("audit.jsonl missing %s:\n%s", want, auditText)
		}
	}
}

// TestRenameAndPulledRollbackOnSaveFailure verifies that OpRename and OpPulled
// roll back in-memory state and return an error when manifest persistence fails
// (Codex #14).
func TestRenameAndPulledRollbackOnSaveFailure(t *testing.T) {
	home := testhome.TempDir(t, "svfl-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const id = "svfl2345"
	// Block manifest.json by placing a non-empty directory at paths.Manifest(id)
	// so m.Save() fails atomically on rename.
	mPath := paths.Manifest(id)
	if err := os.MkdirAll(filepath.Join(mPath, "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}

	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "original-name",
	}
	sup := &Supervisor{
		id: id,
		m:  m,
		sessions: map[string]*sandboxSession{
			id: {id: id, m: m},
		},
	}

	// 1. Rename fails save -> returns save_failed and restores original name.
	var buf bytes.Buffer
	w := proto.NewWriter(&buf)
	rawRename, _ := json.Marshal(map[string]string{"name": "new-name"})
	sup.handleRequest(id, nil, nil, w, proto.Request{ID: 1, Op: api.OpRename, Args: rawRename})
	f, err := proto.Read(bufio.NewReader(&buf))
	if err != nil {
		t.Fatal(err)
	}
	var resp proto.Response
	_ = json.Unmarshal(f.Payload, &resp)
	if resp.OK || resp.Error == nil || resp.Error.Code != "save_failed" {
		t.Fatalf("rename on save failure = %+v, want save_failed", resp)
	}
	if m.Name != "original-name" {
		t.Fatalf("m.Name = %q after failed save, want original-name", m.Name)
	}

	// 2. Pulled fails save -> returns save_failed and removes unpersisted OID.
	buf.Reset()
	oid := strings.Repeat("b", 40)
	rawPulled, _ := json.Marshal(map[string][]string{"commits": {oid}})
	sup.handlePulled(id, w, proto.Request{ID: 2, Op: api.OpPulled, Args: rawPulled})
	f, err = proto.Read(bufio.NewReader(&buf))
	if err != nil {
		t.Fatal(err)
	}
	resp = proto.Response{}
	_ = json.Unmarshal(f.Payload, &resp)
	if resp.OK || resp.Error == nil || resp.Error.Code != "save_failed" {
		t.Fatalf("pulled on save failure = %+v, want save_failed", resp)
	}
	if len(m.Pulled) != 0 {
		t.Fatalf("m.Pulled = %v after failed save, want empty", m.Pulled)
	}
}
