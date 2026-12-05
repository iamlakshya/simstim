package supervisor_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
)

func TestWalledGuestEndedEventDoesNotAlertOrSuppressSandboxExit(t *testing.T) {
	hosttest.New(t)
	id := host.NewID()
	seedSupervisorManifestWithWall(t, id, api.LevelProcess, "process")

	var (
		mu     sync.Mutex
		events []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var ev struct {
			Event string `json:"event"`
		}
		if json.Unmarshal(body, &ev) == nil && ev.Event != "" {
			mu.Lock()
			events = append(events, ev.Event)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	alertsPath := filepath.Join(t.TempDir(), "alerts.toml")
	if err := alerts.Save(alertsPath, api.AlertsConfig{
		Events: []string{alerts.Started, alerts.Exited, alerts.Failed, alerts.OOM},
		Destinations: []api.AlertDestination{
			{Type: "webhook", URL: srv.URL},
		},
	}); err != nil {
		t.Fatalf("alerts.Save: %v", err)
	}

	sb := newFakeSandbox(t)
	done := runSupervisorBG(t, id, sb, supervisor.Options{AlertsPath: alertsPath})
	_, ctlW := startFakeGuestLink(t, sb)
	waitSupervisorRunning(t, id, done)

	// Wait for the initial started alert so we know webhook delivery is active.
	hosttest.WaitFor(t, 5*time.Second, "started alert delivered", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, e := range events {
			if e == alerts.Started {
				return true
			}
		}
		return false
	})

	// Send a forged guest "ended" ctl event followed by a resize event.
	if err := ctlW.WriteJSON(proto.TEvent, guest.Event{
		Type:     "ended",
		Session:  id,
		ExitCode: 0,
	}); err != nil {
		t.Fatalf("send forged ended event: %v", err)
	}
	if err := ctlW.WriteJSON(proto.TEvent, guest.Event{
		Type:    "resize",
		Session: id,
		Cols:    112,
		Rows:    34,
	}); err != nil {
		t.Fatalf("send resize event: %v", err)
	}
	hosttest.WaitFor(t, 3*time.Second, "resize applied after forged ended", func() bool {
		raw, err := host.HolderRequest(id, "info", nil, time.Second)
		if err != nil {
			return false
		}
		var lm host.Manifest
		return json.Unmarshal(raw, &lm) == nil && lm.Term.Cols == 112 && lm.Term.Rows == 34
	})
	// Allow any spurious async webhook delivery a brief moment, then assert
	// that no exited/failed/oom alert fired from the untrusted guest claim.
	time.Sleep(150 * time.Millisecond)
	mu.Lock()
	gotBeforeExit := append([]string(nil), events...)
	mu.Unlock()
	for _, e := range gotBeforeExit {
		if e == alerts.Exited || e == alerts.Failed || e == alerts.OOM {
			t.Fatalf("forged walled guest ended event triggered alert %q (events=%v)", e, gotBeforeExit)
		}
	}

	// Now end the sandbox unexpectedly: finishSandboxExit must still emit the
	// trusted failed alert (it must NOT be suppressed by alertedEnd).
	_ = sb.killWith(supervisor.Exit{Code: 137, Signal: "killed"})
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("supervisor exited with error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("supervisor did not exit after sandbox crash")
	}

	hosttest.WaitFor(t, 5*time.Second, "trusted failed alert delivered", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, e := range events {
			if e == alerts.Failed {
				return true
			}
		}
		return false
	})
}

func TestRemoveOnExitAlertsKeptVsRemoved(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	t.Run("kept_unpulled_commits_delivers_one_sandbox_stopped_alert", func(t *testing.T) {
		hosttest.New(t)
		id := host.NewID()
		seedSupervisorManifestWithWall(t, id, api.LevelProcess, "process")

		repoDir := filepath.Join(paths.WorkDir(id), "repo")
		if err := os.MkdirAll(repoDir, 0o700); err != nil {
			t.Fatal(err)
		}
		runGit := func(args ...string) string {
			t.Helper()
			cmd := exec.Command("git", args...)
			cmd.Dir = repoDir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid",
				"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
			return strings.TrimSpace(string(out))
		}
		runGit("init", "-q")
		if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("one\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", "a.txt")
		runGit("commit", "-q", "-m", "base")
		baseSHA := runGit("rev-parse", "HEAD")
		if err := os.WriteFile(filepath.Join(repoDir, "b.txt"), []byte("two\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", "b.txt")
		runGit("commit", "-q", "-m", "unpulled")

		m, err := host.LoadManifest(id)
		if err != nil {
			t.Fatal(err)
		}
		m.RemoveOnExit = true
		m.RemoveWaitAttach = false
		m.SeedRepos = []api.SeedRepoRecord{{Name: "repo", Dir: repoDir, SeedHead: baseSHA}}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}

		type alertRec struct {
			Event  string `json:"event"`
			Reason string `json:"reason"`
		}
		var (
			mu   sync.Mutex
			recs []alertRec
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var rec alertRec
			if json.Unmarshal(body, &rec) == nil && rec.Event != "" {
				mu.Lock()
				recs = append(recs, rec)
				mu.Unlock()
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		alertsPath := filepath.Join(t.TempDir(), "alerts.toml")
		if err := alerts.Save(alertsPath, api.AlertsConfig{
			Events:       []string{alerts.Started, alerts.SandboxStopped},
			Destinations: []api.AlertDestination{{Type: "webhook", URL: srv.URL}},
		}); err != nil {
			t.Fatalf("alerts.Save: %v", err)
		}

		sb := newFakeSandbox(t)
		done := runSupervisorBG(t, id, sb, supervisor.Options{AlertsPath: alertsPath, StopGrace: 200 * time.Millisecond})
		_, ctlW := startFakeGuestLink(t, sb)
		waitSupervisorRunning(t, id, done)

		hosttest.WaitFor(t, 5*time.Second, "started alert delivered", func() bool {
			mu.Lock()
			defer mu.Unlock()
			for _, rec := range recs {
				if rec.Event == alerts.Started {
					return true
				}
			}
			return false
		})

		if err := ctlW.WriteJSON(proto.TEvent, guest.Event{Type: "ended", Session: id, ExitCode: 0}); err != nil {
			t.Fatalf("write ended: %v", err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("supervisor exit: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("supervisor did not exit on remove_on_exit with unpulled commits")
		}

		lm, err := host.LoadManifest(id)
		if err != nil {
			t.Fatalf("kept session manifest missing: %v", err)
		}
		if lm.Status.State != host.StateStopped || !strings.Contains(lm.Status.Reason, "1 commit that you have not pulled") {
			t.Fatalf("kept session status = %+v, want stopped for 1 unpulled commit", lm.Status)
		}

		mu.Lock()
		got := append([]alertRec(nil), recs...)
		mu.Unlock()
		stoppedCount := 0
		for _, rec := range got {
			if rec.Event == alerts.SandboxStopped {
				stoppedCount++
				if rec.Reason != "unpulled_commits" {
					t.Errorf("sandbox_stopped reason = %q, want unpulled_commits", rec.Reason)
				}
			}
		}
		if stoppedCount != 1 {
			t.Fatalf("sandbox_stopped alerts = %d (all=%+v), want exactly 1", stoppedCount, got)
		}
	})

	t.Run("removed_session_drains_alerts_before_folder_removal", func(t *testing.T) {
		hosttest.New(t)
		id := host.NewID()
		seedSupervisorManifestWithWall(t, id, api.LevelProcess, "process")

		m, err := host.LoadManifest(id)
		if err != nil {
			t.Fatal(err)
		}
		m.RemoveOnExit = true
		m.RemoveWaitAttach = false
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}

		var (
			mu                sync.Mutex
			events            []string
			needsInputEntered = make(chan struct{})
			needsInputDirOK   bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var ev struct {
				Event string `json:"event"`
			}
			if json.Unmarshal(body, &ev) == nil && ev.Event != "" {
				if ev.Event == alerts.NeedsInput {
					select {
					case <-needsInputEntered:
					default:
						close(needsInputEntered)
					}
					// Hold delivery briefly so remove_on_exit races against this
					// in-flight alert: beforeRemove must drain it before deleting SessionDir.
					time.Sleep(80 * time.Millisecond)
					_, statErr := os.Stat(paths.SessionDir(id))
					mu.Lock()
					needsInputDirOK = statErr == nil
					events = append(events, ev.Event)
					mu.Unlock()
				} else {
					mu.Lock()
					events = append(events, ev.Event)
					mu.Unlock()
				}
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		alertsPath := filepath.Join(t.TempDir(), "alerts.toml")
		if err := alerts.Save(alertsPath, api.AlertsConfig{
			Delay:        "0s",
			Events:       []string{alerts.Started, alerts.NeedsInput, alerts.SandboxStopped},
			Destinations: []api.AlertDestination{{Type: "webhook", URL: srv.URL}},
		}); err != nil {
			t.Fatalf("alerts.Save: %v", err)
		}

		sb := newFakeSandbox(t)
		done := runSupervisorBG(t, id, sb, supervisor.Options{AlertsPath: alertsPath, StopGrace: 200 * time.Millisecond})
		_, ctlW := startFakeGuestLink(t, sb)
		waitSupervisorRunning(t, id, done)

		hosttest.WaitFor(t, 5*time.Second, "started alert delivered", func() bool {
			mu.Lock()
			defer mu.Unlock()
			for _, e := range events {
				if e == alerts.Started {
					return true
				}
			}
			return false
		})

		// Emit a needs_input alert, wait until the webhook is in flight, then
		// immediately end the session to trigger stopKindRemoveOnExit.
		if err := ctlW.WriteJSON(proto.TEvent, guest.Event{
			Type:    "alert",
			Session: id,
			Kind:    alerts.NeedsInput,
			Detail:  "waiting",
		}); err != nil {
			t.Fatalf("write needs_input: %v", err)
		}
		select {
		case <-needsInputEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("needs_input webhook never started")
		}
		if err := ctlW.WriteJSON(proto.TEvent, guest.Event{Type: "ended", Session: id, ExitCode: 0}); err != nil {
			t.Fatalf("write ended: %v", err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("supervisor exit: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("supervisor did not exit on removed session")
		}

		if _, err := os.Stat(paths.SessionDir(id)); !os.IsNotExist(err) {
			t.Fatalf("session dir still exists after remove_on_exit: %v", err)
		}
		mu.Lock()
		gotEvents := append([]string(nil), events...)
		dirOK := needsInputDirOK
		mu.Unlock()
		if !dirOK {
			t.Fatalf("session dir disappeared before in-flight needs_input alert drained (events=%v)", gotEvents)
		}
		gotNeedsInput := false
		for _, e := range gotEvents {
			if e == alerts.NeedsInput {
				gotNeedsInput = true
			}
			if e == alerts.SandboxStopped {
				t.Fatalf("removed session unexpectedly emitted sandbox_stopped (events=%v)", gotEvents)
			}
		}
		if !gotNeedsInput {
			t.Fatalf("in-flight needs_input alert was lost (events=%v)", gotEvents)
		}
	})
}
