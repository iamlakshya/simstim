package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestPickLongestWaitingAndFormatting(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	results := []hostSessions{
		{
			Host: "host-a",
			Sessions: []client.Session{
				{ID: "wrk00001", Name: "working", State: api.StateWorking, Since: now.Add(-10 * time.Minute)},
				{ID: "new00001", Name: "newer-a", State: api.StateNeedsInput, Since: now.Add(-1 * time.Minute)},
				{ID: "end00001", Name: "exited", State: api.StateExited, Since: now.Add(-20 * time.Minute)},
			},
		},
		{
			Host: "host-b",
			Sessions: []client.Session{
				{ID: "old00001", Name: "api-tests", State: api.StateNeedsInput, Since: now.Add(-5 * time.Minute)},
				{ID: "tie00001", Name: "same-age", State: api.StateNeedsInput, Since: now.Add(-5 * time.Minute)},
				{ID: "zero0001", Name: "no-ts", State: api.StateNeedsInput},
			},
		},
	}

	got, ok := pickLongestWaiting(results, "", "")
	if !ok || got.Host != "host-b" || got.Session.ID != "old00001" {
		t.Fatalf("pickLongestWaiting = (%+v, %v), want host-b/old00001", got, ok)
	}

	// Excluding host-b/old00001 picks host-b/tie00001 next (same age, ID tie-break).
	got2, ok := pickLongestWaiting(results, "host-b", "old00001")
	if !ok || got2.Host != "host-b" || got2.Session.ID != "tie00001" {
		t.Fatalf("pickLongestWaiting(exclude old) = (%+v, %v), want host-b/tie00001", got2, ok)
	}

	// Format matches DX 7 verbatim and strips control characters.
	plain := formatWaitingDetachLine(waitingCandidate{
		Host:    "my-vps",
		Session: client.Session{ID: "old00001", Name: "api-tests"},
	})
	wantPlain := "api-tests on my-vps needs you: " + brand.Name + " attach --next"
	if plain != wantPlain {
		t.Fatalf("formatWaitingDetachLine(plain) = %q, want %q", plain, wantPlain)
	}
	dirty := formatWaitingDetachLine(waitingCandidate{
		Host:    "my-vps\x1b[31m",
		Session: client.Session{ID: "old00001", Name: "api-tests\x07"},
	})
	if strings.ContainsAny(dirty, "\x1b\x07\r\n") || !strings.HasPrefix(dirty, "api-tests on my-vps") {
		t.Fatalf("formatWaitingDetachLine(dirty) kept control bytes: %q", dirty)
	}
}

func TestAttachNextValidationAndTerminalCheck(t *testing.T) {
	th := newTestHost(t)
	before := len(th.tr.Remotes())

	// --next with an explicit session address is a usage error (exit 2).
	got, code := lineErr(t, "attach", "box/app", "--next")
	if code != 2 || !strings.Contains(got, "--next cannot be combined with a session address") ||
		!strings.Contains(got, "Try: "+brand.Name+" attach --next") {
		t.Errorf("attach box/app --next: exit %d\n%s", code, got)
	}

	// --next without a terminal fails with exit 2 before opening any connection.
	got, code = lineErr(t, "attach", "--next")
	if code != 2 || !strings.Contains(got, "attach needs a terminal") {
		t.Errorf("attach --next without terminal: exit %d\n%s", code, got)
	}
	if n := len(th.tr.Remotes()) - before; n != 0 {
		t.Errorf("attach --next without terminal ran %d host commands: %q", n, th.tr.Remotes()[before:])
	}
}

func TestAttachNextNoneWaitingAndDownHost(t *testing.T) {
	th := newTestHost(t)
	newSession(t, "idle-one", "/bin/sh", "-c", "exec sleep 60")

	// When hosts answer and no session needs input, exit with code 3.
	_, done := inTerminal(t, "attach", "--next")
	var b strings.Builder
	code := printError(&b, wait(t, done), nil, false, false)
	if code != 3 || !strings.Contains(b.String(), "no session needs you") ||
		!strings.Contains(b.String(), "Try: "+brand.Name+" ls") {
		t.Fatalf("attach --next with none waiting: exit %d\n%s", code, b.String())
	}

	// When no host answers at all, return the reach error (exit 1), not code 3.
	th.tr.SetDown(errors.New("the host is down"))
	_, done = inTerminal(t, "attach", "--next")
	b.Reset()
	code = printError(&b, wait(t, done), nil, false, false)
	if code != 1 || strings.Contains(b.String(), "no session needs you") ||
		!strings.Contains(b.String(), "the host is down") {
		t.Fatalf("attach --next with host down: exit %d\n%s", code, b.String())
	}
}

func TestAttachNextCrossHostAddressResolution(t *testing.T) {
	newTestHost(t)
	if err := client.SaveHostLocked(context.Background(), client.Host{Name: "second", SSH: "second"}, ""); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	origList := attachListAll
	t.Cleanup(func() { attachListAll = origList })
	attachListAll = func(_ context.Context, _ []client.Host) []hostSessions {
		return []hostSessions{
			{
				Host: "box",
				Sessions: []client.Session{
					{ID: "new12345", Name: "newer", State: api.StateNeedsInput, Since: now.Add(-1 * time.Minute)},
				},
			},
			{
				Host: "second",
				Sessions: []client.Session{
					{ID: "old12345", Name: "older", State: api.StateNeedsInput, Since: now.Add(-10 * time.Minute)},
				},
			},
		}
	}

	a, err := nextWaitingAddress(context.Background())
	if err != nil {
		t.Fatalf("nextWaitingAddress: %v", err)
	}
	if a.host.Name != "second" || a.ref != "old12345" || !a.byID {
		t.Fatalf("nextWaitingAddress = host=%q ref=%q byID=%v, want second/old12345 (byID)", a.host.Name, a.ref, a.byID)
	}

	line := nextWaitingDetachLine(context.Background(), "second", "old12345")
	want := "newer on box needs you: " + brand.Name + " attach --next"
	if line != want {
		t.Fatalf("nextWaitingDetachLine = %q, want %q", line, want)
	}
}

func TestAttachNextAndDetachNoticeEndToEnd(t *testing.T) {
	newTestHost(t)
	waitNeedsInput := func(id string) {
		t.Helper()
		hosttest.WaitFor(t, 10*time.Second, "session "+id+" needs_input", func() bool {
			m, err := host.LoadManifest(id)
			return err == nil && m.Status.State == host.StateNeedsInput
		})
	}

	olderID := newSession(t, "older-wait", "/bin/sh", "-c", "echo OLDER-WAIT-SCREEN; printf '\\a'; exec sleep 60")
	waitNeedsInput(olderID)
	time.Sleep(25 * time.Millisecond)

	newerID := newSession(t, "newer-wait", "/bin/sh", "-c", "echo NEWER-WAIT-SCREEN; printf '\\a'; exec sleep 60")
	waitNeedsInput(newerID)

	newSession(t, "cur-work", "/bin/sh", "-c", "echo CUR-WORK-SCREEN; exec sleep 60")

	// 1. Detaching from cur-work prints a stderr line naming the longest-waiting session.
	term, done := inTerminal(t, "attach", "box/cur-work")
	term.WaitFor("CUR-WORK-SCREEN")
	term.Type("\x1c")
	if err := wait(t, done); err != nil {
		t.Fatalf("attach cur-work: %v", err)
	}
	term.WaitFor("Detached. cur-work keeps running on box.")
	term.WaitFor("older-wait on box needs you: " + brand.Name + " attach --next")

	// 2. attach --next jumps directly to older-wait (not newer-wait), and
	// detaching from older-wait names newer-wait (excluding older-wait itself).
	term2, done2 := inTerminal(t, "attach", "--next")
	term2.WaitFor("OLDER-WAIT-SCREEN")
	term2.Type("\x1c")
	if err := wait(t, done2); err != nil {
		t.Fatalf("attach --next: %v", err)
	}
	term2.WaitFor("Detached. older-wait keeps running on box.")
	term2.WaitFor("newer-wait on box needs you: " + brand.Name + " attach --next")

	// 3. Remove both waiting sessions; detaching from cur-work prints no waiting line.
	okSaid(t, "rm", "box/"+olderID, "-y")
	okSaid(t, "rm", "box/"+newerID, "-y")
	term3, done3 := inTerminal(t, "attach", "box/cur-work")
	term3.WaitFor("CUR-WORK-SCREEN")
	term3.Type("\x1c")
	if err := wait(t, done3); err != nil {
		t.Fatalf("attach cur-work after rm: %v", err)
	}
	term3.WaitFor("Detached. cur-work keeps running on box.")
	if strings.Contains(string(term3.Output()), "needs you:") {
		t.Errorf("unexpected waiting notice after all waiting sessions removed:\n%s", string(term3.Output()))
	}
}

func TestAttachNextNeverWakesStoppedHost(t *testing.T) {
	h := hosttest.New(t)
	h.Script("ssh", "case \" $* \" in *\" -G \"*) exit 0;; esac\necho \"ssh: connect to host cloud port 22: Connection refused\" >&2; exit 255\n")
	t.Setenv("PATH", filepath.Join(h.Root, "bin")+":"+os.Getenv("PATH"))
	started := filepath.Join(h.Home, "started")
	script := h.Script("provider", "[ \"$1\" = start ] && touch "+started+"; true\n")
	m, _ := withFake(t, nil)
	m.SetState(client.MachineStopped)
	hosts := []client.Host{
		{Name: "cloud", SSH: "cloud", Provider: &client.Provider{Script: script, WakeOnAttach: true}},
		{Name: "vm", Machine: &client.Machine{Provider: "fake", ID: "fake-vm"}},
	}
	if err := client.SaveHosts(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}

	_, _ = nextWaitingAddress(context.Background())
	_ = nextWaitingDetachLine(context.Background(), "other", "sess1234")

	if _, err := os.Stat(started); err == nil {
		t.Error("attach --next ran the provider script's start")
	}
	if strings.Contains(strings.Join(m.Calls(), " "), "start") {
		t.Errorf("attach --next started the stopped machine: %v", m.Calls())
	}
}
