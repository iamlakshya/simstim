package host

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

func writeAuditFixture(t *testing.T, id string, entries []api.PolicyLogEntry) string {
	t.Helper()
	p := paths.AuditLog(id)
	if err := paths.EnsurePrivateDir(filepath.Dir(p)); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range entries {
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func startBridgePipe(t *testing.T) (net.Conn, *bufio.Reader, *proto.Writer) {
	t.Helper()
	cliConn, srvConn := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- RunBridge(srvConn, srvConn)
	}()
	t.Cleanup(func() {
		_ = cliConn.Close()
		_ = srvConn.Close()
		<-done
	})
	br := bufio.NewReader(cliConn)
	bw := proto.NewWriter(cliConn)
	if err := bw.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client",
	}); err != nil {
		t.Fatal(err)
	}
	if f, err := proto.Read(br); err != nil || f.Type != proto.THello {
		t.Fatalf("bridge hello: frame=%+v err=%v", f, err)
	}
	return cliConn, br, bw
}

func TestBridgePolicyLogFiltersChildAndStoppedSession(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("XDG_DATA_HOME", tmp)

	primaryID := api.NewSessionID()
	childID := api.NewSessionID()
	unwalledID := api.NewSessionID()

	for _, m := range []Manifest{
		{
			ID: primaryID, Name: "auth-fix", Agent: AgentInfo{Kind: "claude"},
			Status: Status{State: StateStopped, Since: time.Now().UTC()},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		},
		{
			ID: childID, Name: "auth-fix-sh", SandboxOf: primaryID, Agent: AgentInfo{Kind: "shell"},
			Status: Status{State: StateStopped, Since: time.Now().UTC()},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		},
		{
			ID: unwalledID, Name: "plain", Agent: AgentInfo{Kind: "shell"},
			Status: Status{State: StateWorking, Since: time.Now().UTC()},
		},
	} {
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Now().UTC()
	writeAuditFixture(t, primaryID, []api.PolicyLogEntry{
		{Time: now.Add(-2 * time.Hour).Format(time.RFC3339), Event: "start", Session: primaryID, Wall: "process", Driver: "process"},
		{Time: now.Add(-10 * time.Minute).Format(time.RFC3339), Event: "secret_exposed", Session: primaryID, Wall: "process", Detail: "OPENAI_API_KEY"},
		{Time: now.Add(-5 * time.Minute).Format(time.RFC3339), Event: "egress_held", Session: primaryID, Detail: "api.example.com:443"},
		{Time: now.Add(-1 * time.Minute).Format(time.RFC3339), Event: "port_grant", Session: primaryID, Detail: "port 3000"},
	})

	_, br, bw := startBridgePipe(t)

	call := func(id uint64, args api.PolicyLogArgs) proto.Response {
		t.Helper()
		raw, _ := json.Marshal(args)
		if err := bw.WriteJSON(proto.TRequest, proto.Request{ID: id, Op: "policy.log", Args: raw}); err != nil {
			t.Fatal(err)
		}
		f, err := proto.Read(br)
		if err != nil || f.Type != proto.TResponse {
			t.Fatalf("read response: frame=%+v err=%v", f, err)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Stopped primary returns all 4 entries with derived doors.
	resp := call(1, api.PolicyLogArgs{ID: primaryID})
	if !resp.OK {
		t.Fatalf("policy.log failed: %+v", resp.Error)
	}
	var res api.PolicyLogResult
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		t.Fatal(err)
	}
	if res.Session != primaryID || len(res.Entries) != 4 {
		t.Fatalf("entries = %+v, want 4 for %s", res, primaryID)
	}
	if res.Entries[1].Door != "secret" || res.Entries[2].Door != "net" || res.Entries[3].Door != "port" {
		t.Fatalf("unexpected derived doors: %+v", res.Entries)
	}

	// Child session resolves to the primary's audit log, filtered by --door and --since.
	resp = call(2, api.PolicyLogArgs{ID: childID, Door: "net", Since: "30m"})
	if !resp.OK {
		t.Fatalf("child policy.log failed: %+v", resp.Error)
	}
	res = api.PolicyLogResult{}
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 1 || res.Entries[0].Event != "egress_held" {
		t.Fatalf("filtered entries = %+v, want only egress_held", res.Entries)
	}

	// Unwalled session fails cleanly with bad_request.
	resp = call(3, api.PolicyLogArgs{ID: unwalledID})
	if resp.OK || resp.Error == nil || resp.Error.Code != "bad_request" {
		t.Fatalf("unwalled policy.log = %+v, want bad_request", resp)
	}

	// Unknown door fails with bad_value.
	resp = call(4, api.PolicyLogArgs{ID: primaryID, Door: "bogus"})
	if resp.OK || resp.Error == nil || resp.Error.Code != "bad_value" {
		t.Fatalf("bad door = %+v, want bad_value", resp)
	}

	// Egress JSON entries classify into model, push, secret and net doors for --door filtering.
	writeAuditFixture(t, primaryID, []api.PolicyLogEntry{
		{Time: now.Add(-4 * time.Minute).Format(time.RFC3339), Event: "egress", Session: primaryID, Detail: `{"v":1,"kind":"net","host":"example.com","port":443,"mode":"splice","method":"CONNECT","decision":"allow","rule":"preset:open"}`},
		{Time: now.Add(-3 * time.Minute).Format(time.RFC3339), Event: "egress", Session: primaryID, Detail: `{"v":1,"kind":"net","host":"api.anthropic.com","port":443,"mode":"gateway","method":"POST","path":"/v1/messages","decision":"allow","rule":"agent:claude"}`},
		{Time: now.Add(-2 * time.Minute).Format(time.RFC3339), Event: "egress", Session: primaryID, Detail: `{"v":1,"kind":"net","host":"github.com","port":443,"mode":"intercept","method":"POST","path":"/acme/api.git/git-receive-pack","decision":"deny","rule":"service:receive_pack"}`},
		{Time: now.Add(-1 * time.Minute).Format(time.RFC3339), Event: "egress", Session: primaryID, Detail: `{"v":1,"kind":"net","host":"api.github.com","port":443,"mode":"intercept","method":"POST","path":"/tokens","decision":"allow","rule":"secret_minted","minted":1}`},
	})
	for i, wantDoor := range []string{"net", "model", "push", "secret"} {
		resp = call(uint64(10+i), api.PolicyLogArgs{ID: primaryID, Door: wantDoor})
		if !resp.OK {
			t.Fatalf("policy.log --door %s failed: %+v", wantDoor, resp.Error)
		}
		res = api.PolicyLogResult{}
		if err := json.Unmarshal(resp.Result, &res); err != nil {
			t.Fatal(err)
		}
		if len(res.Entries) != 1 || res.Entries[0].Door != wantDoor {
			t.Fatalf("--door %s returned %+v, want 1 entry with door=%q", wantDoor, res.Entries, wantDoor)
		}
	}
}

func TestBridgePolicyLogWatchFollowsAppends(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("XDG_DATA_HOME", tmp)

	id := api.NewSessionID()
	m := Manifest{
		ID: id, Name: "follow-test", Agent: AgentInfo{Kind: "claude"},
		Status: Status{State: StateWorking, Since: time.Now().UTC()},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	logPath := writeAuditFixture(t, id, []api.PolicyLogEntry{
		{Time: now.Add(-time.Minute).Format(time.RFC3339), Event: "start", Session: id, Wall: "process"},
		{Time: now.Add(-30 * time.Second).Format(time.RFC3339), Event: "egress_allowed", Session: id, Detail: "api.anthropic.com:443"},
	})

	cliConn, br, bw := startBridgePipe(t)
	rawArgs, _ := json.Marshal(api.PolicyLogArgs{ID: id, Door: "net", Follow: true})
	if err := bw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "policy.log.watch", Args: rawArgs}); err != nil {
		t.Fatal(err)
	}
	rf, err := proto.Read(br)
	if err != nil || rf.Type != proto.TResponse {
		t.Fatalf("policy.log.watch resp: %+v err=%v", rf, err)
	}
	var resp proto.Response
	if err := json.Unmarshal(rf.Payload, &resp); err != nil || !resp.OK {
		t.Fatalf("policy.log.watch not ok: %+v err=%v", resp, err)
	}

	cliLink := link.New(&bufferedNetConn{Conn: cliConn, br: br}, link.Guest, link.Options{
		Opener:               link.BridgeOpener(),
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	defer cliLink.Close()

	actx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := cliLink.Accept(actx)
	if err != nil {
		t.Fatalf("accept policy log stream: %v", err)
	}
	defer st.Close()

	sc := bufio.NewScanner(st)
	// First line should be the existing matching "net" entry (not "start").
	if !sc.Scan() {
		t.Fatalf("expected existing net entry, err=%v", sc.Err())
	}
	var first api.PolicyLogEntry
	if err := json.Unmarshal(sc.Bytes(), &first); err != nil || first.Event != "egress_allowed" {
		t.Fatalf("first entry = %+v (err=%v), want egress_allowed", first, err)
	}

	// Append a non-matching "wall" entry followed by a matching "net" entry.
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []api.PolicyLogEntry{
		{Time: time.Now().UTC().Format(time.RFC3339), Event: "rename", Session: id, Detail: "renamed"},
		{Time: time.Now().UTC().Format(time.RFC3339), Event: "egress_denied", Session: id, Detail: "evil.example:443"},
	} {
		b, _ := json.Marshal(e)
		_, _ = f.Write(append(b, '\n'))
	}
	_ = f.Close()

	gotCh := make(chan api.PolicyLogEntry, 1)
	go func() {
		if sc.Scan() {
			var e api.PolicyLogEntry
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				gotCh <- e
			}
		}
	}()
	select {
	case got := <-gotCh:
		if got.Event != "egress_denied" || got.Detail != "evil.example:443" {
			t.Fatalf("followed entry = %+v, want egress_denied evil.example:443", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for followed policy log entry")
	}
}

func TestBridgeInsideRefusesPolicyLog(t *testing.T) {
	if !sessionOps["policy.log"] || !sessionOps["policy.log.watch"] {
		t.Fatal("sessionOps must include policy.log and policy.log.watch")
	}
}
