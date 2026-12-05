package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestWaitAndSendFlagValidation(t *testing.T) {
	newTestHost(t)
	newSession(t, "web", "sleep", "60")

	if got, code := lineErr(t, "wait", "box/web"); code != 2 || !strings.Contains(got, "wait needs --until <state>") {
		t.Errorf("wait without --until: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "wait", "box/web", "--until", "paused"); code != 2 || !strings.Contains(got, `is not a valid state`) {
		t.Errorf("wait bad --until: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "wait", "box/web", "--until", "idle", "--timeout", "-1s"); code != 2 || !strings.Contains(got, "--timeout must be zero or positive") {
		t.Errorf("wait negative --timeout: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "wait", "--until", "idle", "--no-input"); code != 2 || !strings.Contains(got, "wait needs a session") {
		t.Errorf("wait missing session: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "wait", "box/doesnotexist", "--until", "idle"); code != 3 {
		t.Errorf("wait unknown session: exit %d, want 3\n%s", code, got)
	}
	if got, code := lineErr(t, "send", "box/web", "hi", "--timeout", "1m"); code != 2 || !strings.Contains(got, "--timeout needs --wait") {
		t.Errorf("send --timeout without --wait: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "send", "box/web", "hi", "--wait", "bogus"); code != 2 || !strings.Contains(got, `is not a valid state`) {
		t.Errorf("send bad --wait: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "send", "box/web", "hi", "--wait", ""); code != 2 || !strings.Contains(got, `is not a valid state`) {
		t.Errorf("send empty --wait: exit %d\n%s", code, got)
	}
}

func TestWaitReachesStateAndValidatesJSON(t *testing.T) {
	th := newTestHost(t)
	id := newSession(t, "web", "sleep", "60")
	ended := newSession(t, "done", "/bin/sh", "-c", "exit 0")
	agentEnded(t, ended)

	// Already running -> exits 0 with plain text summary on stdout.
	out, errOut, code := mainRun(t, "wait", "box/web", "--until", "running")
	if code != 0 || errOut != "" || !strings.Contains(out, "web on box is ") {
		t.Fatalf("wait running: exit %d stdout=%q stderr=%q", code, out, errOut)
	}

	// Already ended -> exits 0 with valid session JSON.
	out, errOut, code = mainRun(t, "wait", "box/done", "--until", "ended", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("wait ended --json: exit %d stdout=%q stderr=%q", code, out, errOut)
	}
	if err := schema.Validate("session", []byte(out)); err != nil {
		t.Fatalf("wait --json failed session schema: %v\n%s", err, out)
	}
	var sess schema.Session
	if err := json.Unmarshal([]byte(out), &sess); err != nil || sess.ID != ended || sess.State != api.StateExited {
		t.Fatalf("wait ended decoded = %+v (%v)", sess, err)
	}

	// Live transition triggered via host event -> exits 0.
	before := len(th.tr.Remotes())
	stopEmit := make(chan struct{})
	emitDone := make(chan struct{})
	go func() {
		defer close(emitDone)
		for len(th.tr.Remotes()) < before+2 {
			select {
			case <-stopEmit:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
		tick := time.NewTicker(40 * time.Millisecond)
		defer tick.Stop()
		for {
			host.RecordWatchEvent(api.WatchEvent{
				Event:   api.EventNeedsInput,
				Session: id,
				Name:    "web",
			})
			select {
			case <-stopEmit:
				return
			case <-tick.C:
			}
		}
	}()
	out, errOut, code = mainRun(t, "wait", "box/"+id, "--until", "needs_input", "--timeout", "5s", "--json")
	close(stopEmit)
	<-emitDone
	if code != 0 || errOut != "" {
		t.Fatalf("wait live needs_input: exit %d stdout=%q stderr=%q", code, out, errOut)
	}
	if err := schema.Validate("session", []byte(out)); err != nil {
		t.Fatalf("wait live --json failed session schema: %v\n%s", err, out)
	}
}

func TestWaitTimeoutExits124AndSessionRemovedExits3(t *testing.T) {
	th := newTestHost(t)
	id := newSession(t, "web", "sleep", "60")

	// Timeout (text): exit 124, Error: + Try: on stderr, empty stdout.
	out, errOut, code := mainRun(t, "wait", "box/web", "--until", "ended", "--timeout", "500ms")
	if code != 124 || out != "" || !strings.Contains(errOut, "Error: timed out after 500ms waiting for web on box to reach ended") || !strings.Contains(errOut, "Try:") {
		t.Fatalf("wait timeout text: exit %d stdout=%q stderr=%q", code, out, errOut)
	}

	// Timeout (--json): exit 124, valid error schema on stderr, empty stdout.
	out, errOut, code = mainRun(t, "wait", "box/web", "--until", "ended", "--timeout", "500ms", "--json")
	if code != 124 || out != "" {
		t.Fatalf("wait timeout --json: exit %d stdout=%q stderr=%q", code, out, errOut)
	}
	if err := schema.Validate("error", []byte(strings.TrimSpace(errOut))); err != nil {
		t.Fatalf("wait timeout error JSON failed schema: %v\n%s", err, errOut)
	}
	var errLine schema.ErrorLine
	if err := json.Unmarshal([]byte(strings.TrimSpace(errOut)), &errLine); err != nil ||
		errLine.Error.Code != "wait_timeout" || errLine.Error.Kind != "timeout" || errLine.Error.Exit != 124 {
		t.Fatalf("wait timeout error JSON = %+v (%v)", errLine, err)
	}

	// Session removed while waiting -> exits 3 immediately.
	before := len(th.tr.Remotes())
	stopRm := make(chan struct{})
	rmDone := make(chan struct{})
	go func() {
		defer close(rmDone)
		for len(th.tr.Remotes()) < before+2 {
			select {
			case <-stopRm:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
		select {
		case <-stopRm:
			return
		case <-time.After(50 * time.Millisecond):
		}
		_, _ = host.Delete(id)
	}()
	out, errOut, code = mainRun(t, "wait", "box/"+id, "--until", "ended", "--timeout", "5s")
	close(stopRm)
	<-rmDone
	if code != 3 || out != "" || !strings.Contains(errOut, "was removed") {
		t.Fatalf("wait removed: exit %d stdout=%q stderr=%q", code, out, errOut)
	}
}

func TestSendWithWaitWaitsForPostSendState(t *testing.T) {
	newTestHost(t)
	id := newSession(t, "sh", "/bin/sh", "-c", "read line; exit 0")

	out, errOut, code := mainRun(t, "send", "box/"+id, "quit", "--wait", "ended", "--timeout", "5s", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("send --wait ended --json: exit %d stdout=%q stderr=%q", code, out, errOut)
	}
	if err := schema.Validate("session", []byte(out)); err != nil {
		t.Fatalf("send --wait --json failed session schema: %v\n%s", err, out)
	}
	var sess schema.Session
	if err := json.Unmarshal([]byte(out), &sess); err != nil || sess.ID != id || !client.Ended(client.Session{State: sess.State}) {
		t.Fatalf("send --wait ended decoded = %+v (%v)", sess, err)
	}
}
