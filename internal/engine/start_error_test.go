package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestEnrichStartFailedErrorDataTextAndTry(t *testing.T) {
	t.Parallel()
	const id = "zrj4mibd"
	rawData, _ := json.Marshal(api.StartFailedData{ID: id})
	orig := &client.UserError{
		Msg:  "shell is not in the session's image docker.io/library/buildpack-deps:trixie-scm (not found on PATH)",
		Hint: "Check the session log with the host doctor.",
		Code: "start_failed",
		Kind: client.KindFailed,
		Data: rawData,
	}

	got := EnrichStartFailedError("ha", orig)
	var ee *Error
	if !errors.As(got, &ee) {
		t.Fatalf("expected *engine.Error, got %T: %v", got, got)
	}
	if ee.Code != "start_failed" || ee.Kind != client.KindFailed {
		t.Fatalf("code/kind = (%q, %v), want (start_failed, KindFailed)", ee.Code, ee.Kind)
	}
	wantTry := brand.Name + " rm ha/" + id
	if ee.Try.FormatCLI() != wantTry {
		t.Errorf("Try = %q, want %q", ee.Try.FormatCLI(), wantTry)
	}
	if !strings.Contains(ee.Message, "Errored session ha/"+id+" was left on ha") ||
		!strings.Contains(ee.Message, brand.Name+" rm ha/"+id) {
		t.Errorf("Message did not name left session and rm command: %q", ee.Message)
	}
	var d api.StartFailedData
	if err := json.Unmarshal(ee.Data, &d); err != nil {
		t.Fatalf("unmarshal Data (%q): %v", string(ee.Data), err)
	}
	if d.ID != id || d.Address != "ha/"+id {
		t.Fatalf("Data = %+v, want ID=%q Address=%q", d, id, "ha/"+id)
	}

	// errors.As(*client.UserError) must return the enriched message/hint/data, not orig.
	var ue *client.UserError
	if !errors.As(got, &ue) || ue.Hint != wantTry || !strings.Contains(ue.Msg, "ha/"+id) {
		t.Fatalf("errors.As(*client.UserError) = %+v, want enriched hint %q", ue, wantTry)
	}

	// Calling EnrichStartFailedError a second time must be idempotent.
	twice := EnrichStartFailedError("ha", got)
	if twice.Error() != got.Error() {
		t.Errorf("EnrichStartFailedError not idempotent:\nfirst:  %q\nsecond: %q", got.Error(), twice.Error())
	}

	// Errors without a valid StartFailedData session ID pass through unchanged.
	plain := &client.UserError{Msg: "boom", Hint: "Try again.", Code: "start_failed", Kind: client.KindFailed}
	if same := EnrichStartFailedError("ha", plain); !errors.Is(same, plain) || same.Error() != plain.Error() {
		t.Fatalf("plain error was altered: got %v, want %v", same, plain)
	}

	// Invalid host names and untrusted remote d.Address values are never repeated in hints or data.
	for _, tc := range []struct {
		name      string
		host      string
		remoteAdr string
		wantAddr  string
		wantTry   string
	}{
		{name: "leading dash host", host: "-evil", wantAddr: id, wantTry: brand.Name + " rm " + id},
		{name: "shell metachar host", host: "bad;rm", wantAddr: id, wantTry: brand.Name + " rm " + id},
		{name: "untrusted remote leading dash address", host: "", remoteAdr: "-evil/" + id, wantAddr: id, wantTry: brand.Name + " rm " + id},
		{name: "untrusted remote mismatched id address", host: "", remoteAdr: "ha/other123", wantAddr: id, wantTry: brand.Name + " rm " + id},
		{name: "valid remote address when host empty", host: "", remoteAdr: "ha/" + id, wantAddr: "ha/" + id, wantTry: brand.Name + " rm ha/" + id},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(api.StartFailedData{ID: id, Address: tc.remoteAdr})
			err := EnrichStartFailedError(tc.host, &client.UserError{
				Msg:  "start failed",
				Code: "start_failed",
				Kind: client.KindFailed,
				Data: raw,
			})
			var ee *Error
			if !errors.As(err, &ee) {
				t.Fatalf("expected *Error, got %T: %v", err, err)
			}
			if ee.Try.FormatCLI() != tc.wantTry {
				t.Fatalf("Try = %q, want %q", ee.Try.FormatCLI(), tc.wantTry)
			}
			var gotData api.StartFailedData
			if uerr := json.Unmarshal(ee.Data, &gotData); uerr != nil || gotData.Address != tc.wantAddr {
				t.Fatalf("Data = %q (%v), want Address=%q", string(ee.Data), uerr, tc.wantAddr)
			}
			if tc.host != "" && !client.ValidHostName(tc.host) && strings.Contains(ee.Message, tc.host) {
				t.Fatalf("invalid host %q leaked into Message: %q", tc.host, ee.Message)
			}
			if tc.remoteAdr != "" && tc.wantAddr == id && strings.Contains(ee.Message, tc.remoteAdr) {
				t.Fatalf("untrusted remote address %q leaked into Message: %q", tc.remoteAdr, ee.Message)
			}
		})
	}
}

type failingSessionConn struct {
	err error
}

func (f *failingSessionConn) NewSession(context.Context, client.NewArgs) (*client.Session, error) {
	return nil, f.err
}

func (f *failingSessionConn) Close() {}

func TestStartPathsEnrichFailedStartWithSessionRecord(t *testing.T) {
	t.Parallel()
	const id = "abcd2345"
	rawData, _ := json.Marshal(api.StartFailedData{ID: id})
	startErr := &client.UserError{
		Msg:  "shell is not in the session's image docker.io/library/buildpack-deps:trixie-scm (not found on PATH)",
		Hint: "Check the session log with the host doctor.",
		Code: "start_failed",
		Kind: client.KindFailed,
		Data: rawData,
	}
	assertEnriched := func(t *testing.T, err error) {
		t.Helper()
		var ee *Error
		if !errors.As(err, &ee) {
			t.Fatalf("expected *engine.Error, got %T: %v", err, err)
		}
		var d api.StartFailedData
		if uerr := json.Unmarshal(ee.Data, &d); uerr != nil || d.ID != id || d.Address != "box/"+id {
			t.Fatalf("data = %q (%+v, %v), want id=%q address=box/%s", string(ee.Data), d, uerr, id, id)
		}
		if wantTry := brand.Name + " rm box/" + id; ee.Try.FormatCLI() != wantTry {
			t.Errorf("try = %q, want %q", ee.Try.FormatCLI(), wantTry)
		}
		if !strings.Contains(ee.Message, "Errored session box/"+id+" was left on box") {
			t.Errorf("message = %q", ee.Message)
		}
	}

	t.Run("CreateSession (new)", func(t *testing.T) {
		eng, _ := newIsolatedEngine(t)
		fc := &failingSessionConn{err: startErr}
		_, err := eng.CreateSession(context.Background(), CreateSessionRequest{
			Host:               client.Host{Name: "box", SSH: "box"},
			Conn:               fc,
			Args:               client.NewArgs{Agent: "shell", Argv: []string{"shell"}},
			SkipRuntimeUpgrade: true,
			LoadSetupAnswers:   func(string) client.SetupAnswers { return client.SetupAnswers{} },
			LoadGrantAnswers:   func(string) client.GrantAnswers { return client.GrantAnswers{} },
		}, nil)
		assertEnriched(t, err)
	})

	t.Run("OpenShellSession (shell --new)", func(t *testing.T) {
		eng, _ := newIsolatedEngine(t)
		fc := &failingSessionConn{err: startErr}
		_, err := eng.OpenShellSession(context.Background(), OpenShellRequest{
			Host:     client.Host{Name: "box", SSH: "box"},
			Conn:     fc,
			Target:   client.Session{ID: "src23456", Name: "app", Cwd: "/tmp"},
			New:      true,
			Settings: &client.Settings{},
		}, nil)
		assertEnriched(t, err)
	})

	t.Run("StartAgentFolderSession (run)", func(t *testing.T) {
		tr := &clienttest.Transport{Features: []string{"sandbox", api.FeatureMirror}}
		m := clienttest.NewMachine(client.MachineRunning, tr)
		eng, _ := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
		h := client.Host{Name: "box", WallFloor: api.LevelProcess, Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}
		a, _ := agents.Find("claude")
		_, err := eng.StartAgentFolderSession(context.Background(), AgentFolderSessionRequest{
			Host:      h,
			Settings:  client.Settings{},
			Agent:     a,
			LaptopDir: t.TempDir(),
			Hooks: &LocalHooks{
				PrepareMirror: func(context.Context, Observer, client.Host, client.Settings, agents.Agent, string) (*MirrorPlan, error) {
					return &MirrorPlan{
						StartSession: func(context.Context, *client.Conn, client.Host, client.NewArgs) (*client.Session, error) {
							return nil, startErr
						},
					}, nil
				},
			},
		}, nil)
		assertEnriched(t, err)
	})

	t.Run("StartDeferred keeps errored session instead of deleting it", func(t *testing.T) {
		tr := &clienttest.Transport{
			Features: []string{"sandbox", api.FeatureSFTP, api.FeatureSeed},
		}
		tr.Fail(api.OpSessionStart, &proto.Error{
			Code:    "start_failed",
			Message: "shell is not in the session's image docker.io/library/buildpack-deps:trixie-scm (not found on PATH)",
			Hint:    "Check the session log with the host doctor.",
			Data:    rawData,
		})
		m := clienttest.NewMachine(client.MachineRunning, tr)
		eng, _ := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
		h := client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-def"}}
		conn, err := eng.dialSession(context.Background(), h, false)
		if err != nil {
			t.Fatalf("dialSession: %v", err)
		}
		defer conn.Close()
		cc := clientConnOf(conn)
		_, err = cc.StartDeferred(context.Background(), api.SessionStartArgs{ID: id})
		if !HasStartFailedSession(err) {
			t.Fatalf("StartDeferred error missing StartFailedData: %v", err)
		}
		assertEnriched(t, EnrichStartFailedError(h.Name, err))
	})
}
