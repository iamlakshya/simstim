package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestOpenBareSessionBoundsConcurrencySortsDeterministicallyAndSurfacesFailures(t *testing.T) {
	t.Parallel()

	t.Run("no hosts returns KindFailed", func(t *testing.T) {
		eng, _ := newIsolatedEngine(t)
		_, err := eng.ShowSession(context.Background(), ShowSessionRequest{Session: "app"})
		var ee *Error
		if !errors.As(err, &ee) || ee.Code != "no_hosts" || ee.Kind != client.KindFailed {
			t.Fatalf("ShowSession no_hosts = %#v, want Code=no_hosts Kind=KindFailed", err)
		}
		_, err = eng.ResolveWatchTarget(context.Background(), WatchEventsRequest{Follow: true})
		if !errors.As(err, &ee) || ee.Code != "no_hosts" || ee.Kind != client.KindFailed {
			t.Fatalf("ResolveWatchTarget no_hosts = %#v, want Code=no_hosts Kind=KindFailed", err)
		}
	})

	t.Run("concurrency bounded to maxBareLookupConcurrency", func(t *testing.T) {
		_, store := newIsolatedEngine(t)
		hosts := make([]client.Host, 16)
		for i := range hosts {
			hosts[i] = client.Host{Name: fmt.Sprintf("h%02d", i), SSH: fmt.Sprintf("h%02d", i)}
		}
		if err := store.SaveHosts(context.Background(), hosts); err != nil {
			t.Fatalf("SaveHosts: %v", err)
		}
		var active, maxSeen atomic.Int32
		eng := New(Deps{
			Store: store,
			Dial: func(_ context.Context, _ client.Host, _ bool) (SessionConn, error) {
				cur := active.Add(1)
				for {
					prev := maxSeen.Load()
					if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(15 * time.Millisecond)
				active.Add(-1)
				return &stubConn{}, nil
			},
		})
		_, err := eng.ShowSession(context.Background(), ShowSessionRequest{Session: "missing"})
		var ee *Error
		if !errors.As(err, &ee) || ee.Code != "session_not_found" {
			t.Fatalf("err = %v, want session_not_found", err)
		}
		if got := int(maxSeen.Load()); got > maxBareLookupConcurrency {
			t.Fatalf("max concurrent bare dials = %d, want <= %d", got, maxBareLookupConcurrency)
		}
	})

	t.Run("ambiguous matches sorted deterministically by host and ID", func(t *testing.T) {
		_, store := newIsolatedEngine(t)
		if err := store.SaveHosts(context.Background(), []client.Host{
			{Name: "zeta", SSH: "zeta"},
			{Name: "alpha", SSH: "alpha"},
		}); err != nil {
			t.Fatalf("SaveHosts: %v", err)
		}
		eng := New(Deps{
			Store: store,
			Dial: func(_ context.Context, h client.Host, _ bool) (SessionConn, error) {
				if h.Name == "alpha" {
					time.Sleep(25 * time.Millisecond)
					return &stubConn{sessions: []client.Session{{ID: "aaaa2222", Name: "app", Alive: true}}}, nil
				}
				return &stubConn{sessions: []client.Session{{ID: "zzzz7777", Name: "app", Alive: true}}}, nil
			},
		})
		_, err := eng.ShowSession(context.Background(), ShowSessionRequest{Session: "app"})
		var ee *Error
		if !errors.As(err, &ee) || ee.Code != "session_ambiguous" {
			t.Fatalf("err = %v, want session_ambiguous", err)
		}
		alphaIdx := strings.Index(ee.Message, "alpha/aaaa2222")
		zetaIdx := strings.Index(ee.Message, "zeta/zzzz7777")
		if alphaIdx < 0 || zetaIdx < 0 || alphaIdx > zetaIdx {
			t.Fatalf("matches not sorted deterministically: %q", ee.Message)
		}
		if !strings.Contains(ee.Try.FormatCLI(), "alpha/aaaa2222") {
			t.Fatalf("Try = %q, want alpha/aaaa2222 first", ee.Try.FormatCLI())
		}
	})

	t.Run("partial host failures surface failed_hosts and refuse unverified bare match", func(t *testing.T) {
		_, store := newIsolatedEngine(t)
		if err := store.SaveHosts(context.Background(), []client.Host{
			{Name: "alpha", SSH: "alpha"},
			{Name: "beta", SSH: "beta"},
		}); err != nil {
			t.Fatalf("SaveHosts: %v", err)
		}
		eng := New(Deps{
			Store: store,
			Dial: func(_ context.Context, h client.Host, _ bool) (SessionConn, error) {
				if h.Name == "beta" {
					return nil, errors.New("beta ssh connection refused")
				}
				return &stubConn{sessions: []client.Session{{ID: "abcd2345", Name: "app", Alive: true}}}, nil
			},
		})
		// 0 matches on answering host + 1 failed host -> session_unsure naming beta.
		_, err := eng.ShowSession(context.Background(), ShowSessionRequest{Session: "missing"})
		var ee *Error
		if !errors.As(err, &ee) || ee.Code != "session_unsure" || ee.Kind != client.KindUsage {
			t.Fatalf("missing with partial failure = %#v, want session_unsure", err)
		}
		if !strings.Contains(ee.Message, "beta") || !strings.Contains(ee.Message, "connection refused") {
			t.Fatalf("message did not name failed host: %q", ee.Message)
		}
		var payload struct {
			FailedHosts []bareLookupFailureEntry `json:"failed_hosts"`
		}
		if uerr := json.Unmarshal(ee.Data, &payload); uerr != nil || len(payload.FailedHosts) != 1 || payload.FailedHosts[0].Host != "beta" {
			t.Fatalf("failed_hosts data = %q (%v)", string(ee.Data), uerr)
		}

		// 1 match on answering host + 1 failed host -> session_unsure requiring full address.
		_, err = eng.ShowSession(context.Background(), ShowSessionRequest{Session: "app"})
		if !errors.As(err, &ee) || ee.Code != "session_unsure" {
			t.Fatalf("single match with partial failure = %#v, want session_unsure", err)
		}
		if !strings.Contains(ee.Try.FormatCLI(), "alpha/abcd2345") {
			t.Fatalf("Try = %q, want alpha/abcd2345", ee.Try.FormatCLI())
		}
	})

	t.Run("bare lookup prefers ID over name on the same host", func(t *testing.T) {
		_, store := newIsolatedEngine(t)
		if err := store.SaveHosts(context.Background(), []client.Host{{Name: "alpha", SSH: "alpha"}}); err != nil {
			t.Fatalf("SaveHosts: %v", err)
		}
		eng := New(Deps{
			Store: store,
			Dial: func(_ context.Context, _ client.Host, _ bool) (SessionConn, error) {
				return &stubConn{sessions: []client.Session{
					{ID: "app", Name: "other", Alive: true},
					{ID: "zzzz9999", Name: "app", Alive: true},
				}}, nil
			},
		})
		res, err := eng.ShowSession(context.Background(), ShowSessionRequest{Session: "app"})
		if err != nil {
			t.Fatalf("ShowSession(app) = %v, want ID match to win over same-host name", err)
		}
		if res.Session.ID != "app" {
			t.Fatalf("ShowSession(app).ID = %q, want app", res.Session.ID)
		}
	})

	t.Run("qualified openSessionOnHost bounds dial with a deadline", func(t *testing.T) {
		_, store := newIsolatedEngine(t)
		if err := store.SaveHosts(context.Background(), []client.Host{{Name: "box", SSH: "box"}}); err != nil {
			t.Fatalf("SaveHosts: %v", err)
		}
		var dialDeadlines []time.Duration
		eng := New(Deps{
			Store: store,
			Dial: func(ctx context.Context, _ client.Host, _ bool) (SessionConn, error) {
				dl, ok := ctx.Deadline()
				if !ok {
					t.Error("dialSession received context with no deadline")
				} else {
					dialDeadlines = append(dialDeadlines, time.Until(dl))
				}
				return &stubConn{sessions: []client.Session{{ID: "abcd2345", Name: "app", Alive: true}}}, nil
			},
		})
		if opened, err := eng.openSessionOnHost(context.Background(), "box", "abcd2345", false); err != nil {
			t.Fatalf("openSessionOnHost(!allowWake): %v", err)
		} else {
			opened.conn.Close()
		}
		if opened, err := eng.openSessionOnHost(context.Background(), "box", "abcd2345", true); err != nil {
			t.Fatalf("openSessionOnHost(allowWake): %v", err)
		} else {
			opened.conn.Close()
		}
		if len(dialDeadlines) != 2 || dialDeadlines[0] > defaultListTimeout+time.Second || dialDeadlines[1] < defaultListTimeout {
			t.Fatalf("dial deadlines = %v, want (~%v, ~%v)", dialDeadlines, defaultListTimeout, defaultWakeDialTimeout)
		}
	})

	t.Run("bare lookup returns KindCancelled when cancelled after partial answer", func(t *testing.T) {
		_, store := newIsolatedEngine(t)
		if err := store.SaveHosts(context.Background(), []client.Host{
			{Name: "alpha", SSH: "alpha"},
			{Name: "beta", SSH: "beta"},
		}); err != nil {
			t.Fatalf("SaveHosts: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		alphaDone := make(chan struct{})
		eng := New(Deps{
			Store: store,
			Dial: func(dctx context.Context, h client.Host, _ bool) (SessionConn, error) {
				if h.Name == "alpha" {
					defer close(alphaDone)
					return &stubConn{}, nil
				}
				<-alphaDone
				cancel()
				<-dctx.Done()
				return nil, dctx.Err()
			},
		})
		_, err := eng.openBareSession(ctx, "app", false)
		var ee *Error
		if !errors.As(err, &ee) || ee.Kind != client.KindCancelled {
			t.Fatalf("cancelled bare lookup = %#v, want KindCancelled", err)
		}
	})

	t.Run("bare lookup when every host fails preserves all failed hosts", func(t *testing.T) {
		_, store := newIsolatedEngine(t)
		if err := store.SaveHosts(context.Background(), []client.Host{
			{Name: "zeta", SSH: "zeta"},
			{Name: "alpha", SSH: "alpha"},
		}); err != nil {
			t.Fatalf("SaveHosts: %v", err)
		}
		eng := New(Deps{
			Store: store,
			Dial: func(_ context.Context, h client.Host, _ bool) (SessionConn, error) {
				return nil, fmt.Errorf("%s unreachable", h.Name)
			},
		})
		_, err := eng.openBareSession(context.Background(), "app", false)
		var ee *Error
		if !errors.As(err, &ee) {
			t.Fatalf("expected *Error, got %T: %v", err, err)
		}
		if !strings.Contains(ee.Message, "alpha") || !strings.Contains(ee.Message, "zeta") {
			t.Fatalf("message dropped failed hosts: %q", ee.Message)
		}
		var payload struct {
			FailedHosts []bareLookupFailureEntry `json:"failed_hosts"`
		}
		if uerr := json.Unmarshal(ee.Data, &payload); uerr != nil || len(payload.FailedHosts) != 2 ||
			payload.FailedHosts[0].Host != "alpha" || payload.FailedHosts[1].Host != "zeta" {
			t.Fatalf("failed_hosts = %q (%v), want [alpha, zeta]", string(ee.Data), uerr)
		}
	})

	t.Run("bare lookup records non-sessionLister host as failure", func(t *testing.T) {
		_, store := newIsolatedEngine(t)
		if err := store.SaveHosts(context.Background(), []client.Host{
			{Name: "alpha", SSH: "alpha"},
			{Name: "beta", SSH: "beta"},
		}); err != nil {
			t.Fatalf("SaveHosts: %v", err)
		}
		eng := New(Deps{
			Store: store,
			Dial: func(_ context.Context, h client.Host, _ bool) (SessionConn, error) {
				if h.Name == "beta" {
					return &failingSessionConn{}, nil
				}
				return &stubConn{sessions: []client.Session{{ID: "abcd2345", Name: "app", Alive: true}}}, nil
			},
		})
		_, err := eng.openBareSession(context.Background(), "app", false)
		var ee *Error
		if !errors.As(err, &ee) || ee.Code != "session_unsure" {
			t.Fatalf("non-lister host bare lookup = %#v, want session_unsure", err)
		}
		if !strings.Contains(ee.Message, "beta") {
			t.Fatalf("session_unsure message did not name beta: %q", ee.Message)
		}

		// ResolveSessionAddress (listHostsForBareLookup) must also surface the
		// non-sessionLister host as unanswered via requireSessionLister rather
		// than caching an authoritative empty list.
		_, rerr := eng.ResolveSessionAddress(context.Background(), "app", ResolveSessionOptions{Strict: true})
		var be *BareSessionResolutionError
		if !errors.As(rerr, &be) || be.Kind != BareResolutionUnsure || !slices.Equal(be.Unanswered, []string{"beta"}) {
			t.Fatalf("ResolveSessionAddress(strict) with non-lister beta = %#v, want BareResolutionUnsure [beta]", rerr)
		}
		rows := eng.listHostsForBareLookup(context.Background(), []client.Host{{Name: "beta", SSH: "beta"}})
		if len(rows) != 1 || rows[0].Err == nil {
			t.Fatalf("listHostsForBareLookup(non-lister) = %+v, want non-nil Err", rows)
		}
	})
}

func TestDefaultRenderPlainScreenUsesTerminalEmulator(t *testing.T) {
	t.Parallel()
	eng, _ := newIsolatedEngine(t)

	// Carriage return overwrites row 0 instead of splitting into two lines.
	lines := eng.renderPlainScreen([]byte("old\rnew"), 40, 4)
	if len(lines) != 4 || lines[0] != "new" || lines[1] != "" {
		t.Fatalf("renderPlainScreen(old\\rnew) = %q, want row 0 = new", lines)
	}

	// Charset designations (ESC ( B), DCS, and APC sequences are stripped cleanly.
	raw := []byte("\x1b(Bhello\x1bP1$r0m\x1b\\\x1b_Gpayload\x1b\\ world")
	lines = eng.renderPlainScreen(raw, 40, 4)
	if lines[0] != "hello world" {
		t.Fatalf("renderPlainScreen(escapes) row 0 = %q, want %q", lines[0], "hello world")
	}
}

func TestApplyInSessionResolvesNativelyOverSessionLister(t *testing.T) {
	t.Parallel()
	fc := &stubConn{
		sessions: []client.Session{{ID: "abcd2345", Name: "my-app", Alive: true}},
	}
	var a client.NewArgs
	if err := applyInSession(context.Background(), fc, "box", StartSessionRequest{In: "box/my-app"}, &a); err != nil {
		t.Fatalf("applyInSession(box/my-app): %v", err)
	}
	if a.In != "abcd2345" {
		t.Fatalf("a.In = %q, want abcd2345", a.In)
	}

	// Wrong host prefix fails with host_mismatch and a runnable hint (no leading "Use ").
	var ue *client.UserError
	err := applyInSession(context.Background(), fc, "box", StartSessionRequest{In: "other/my-app"}, &a)
	if !errors.As(err, &ue) || ue.Code != "host_mismatch" {
		t.Fatalf("host mismatch err = %v, want host_mismatch", err)
	}
	if want := brand.Name + " new box --in my-app"; ue.Hint != want {
		t.Fatalf("host_mismatch hint = %q, want %q", ue.Hint, want)
	}
	// Empty remainder or leading-dash remainder emits a complete sentence rather than --in '' or --in -flag.
	for _, raw := range []string{"other/", "other/-flag"} {
		err = applyInSession(context.Background(), fc, "box", StartSessionRequest{In: raw}, &a)
		if !errors.As(err, &ue) || ue.Code != "host_mismatch" {
			t.Fatalf("host mismatch(%q) err = %v, want host_mismatch", raw, err)
		}
		if !strings.HasSuffix(ue.Hint, ".") || strings.Contains(ue.Hint, "--in ''") || strings.Contains(ue.Hint, "-flag") {
			t.Fatalf("host_mismatch(%q) hint = %q, want imperative sentence ending with '.'", raw, ue.Hint)
		}
	}

	// Direct valid session ID works even when conn does not implement sessionLister.
	a = client.NewArgs{}
	if err := applyInSession(context.Background(), nil, "box", StartSessionRequest{In: "ef234567"}, &a); err != nil {
		t.Fatalf("applyInSession(nil, valid ID): %v", err)
	}
	if a.In != "ef234567" {
		t.Fatalf("a.In = %q, want ef234567", a.In)
	}
}

func TestOpenShellSessionUsesSupervisorAndFallsBackOnNotWalled(t *testing.T) {
	t.Parallel()
	eng, _ := newIsolatedEngine(t)
	h := client.Host{Name: "box"}
	supervisedNone := client.Session{
		ID:   "aaaa1111",
		Cwd:  "/srv/app",
		Wall: &api.WallInfo{Level: api.LevelNone, Driver: api.LevelNone},
	}
	child := client.Session{
		ID:        "bbbb2222",
		Agent:     "shell",
		Alive:     true,
		SandboxOf: "aaaa1111",
	}

	// Supervised "none" session reuses an existing child shell.
	fc := &stubConn{sessions: []client.Session{supervisedNone, child}}
	res, err := eng.OpenShellSession(context.Background(), OpenShellRequest{
		Host:         h,
		Conn:         fc,
		Target:       supervisedNone,
		Settings:     &client.Settings{},
		SkipRemember: true,
	}, nil)
	if err != nil || res.Created || res.Session.ID != "bbbb2222" {
		t.Fatalf("reuse supervised none shell: res=%+v err=%v", res, err)
	}

	// Supervised "none" session with New: true tries In=target.ID and falls back to
	// unwalled host shell when the helper answers not_walled.
	fcFallback := &stubConn{
		onNew: func(call int, a client.NewArgs) (*client.Session, error) {
			if call == 1 {
				if a.In != "aaaa1111" {
					t.Fatalf("first call In = %q, want aaaa1111", a.In)
				}
				return nil, &client.UserError{Msg: "not walled", Code: "not_walled"}
			}
			return &client.Session{ID: "cccc3333", Agent: "shell", Cwd: a.Cwd, Alive: true}, nil
		},
	}
	res, err = eng.OpenShellSession(context.Background(), OpenShellRequest{
		Host:         h,
		Conn:         fcFallback,
		Target:       supervisedNone,
		New:          true,
		Settings:     &client.Settings{},
		SkipRemember: true,
	}, nil)
	if err != nil || !res.Created || len(fcFallback.calls) != 2 {
		t.Fatalf("not_walled fallback: res=%+v err=%v calls=%+v", res, err, fcFallback.calls)
	}
	if fcFallback.calls[1].Wall != api.LevelNone || !fcFallback.calls[1].Downgrade || fcFallback.calls[1].Cwd != "/srv/app" {
		t.Fatalf("fallback args = %+v, want unwalled shell in /srv/app", fcFallback.calls[1])
	}
}

func TestShellAndUnwalledWarnOnCorruptConfigAndProbeFailure(t *testing.T) {
	t.Parallel()
	eng, store := newIsolatedEngine(t)
	if err := os.MkdirAll(store.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.SettingsPath(), []byte("[[broken toml"), 0o600); err != nil {
		t.Fatal(err)
	}

	var shellWarns []Step
	shellObs := FuncObserver{
		OnStep: func(s Step) {
			if s.ID == "config.warning" && s.State == StepWarn {
				shellWarns = append(shellWarns, s)
			}
		},
	}
	if _, err := eng.OpenShellSession(context.Background(), OpenShellRequest{
		Host:         client.Host{Name: "box"},
		Conn:         &stubConn{},
		Target:       client.Session{ID: "aaaa1111", Cwd: "/tmp"},
		SkipRemember: true,
	}, shellObs); err != nil {
		t.Fatalf("OpenShellSession: %v", err)
	}
	if len(shellWarns) != 1 {
		t.Fatalf("OpenShellSession config warnings = %+v, want 1", shellWarns)
	}

	// StartUnwalledSession warns on both corrupt config.toml and wall-probe failure,
	// recording WallFloor = "unknown" instead of fabricating "none".
	var unwalledWarns []string
	unwalledObs := FuncObserver{
		OnStep: func(s Step) {
			if s.State == StepWarn {
				unwalledWarns = append(unwalledWarns, s.ID)
			}
		},
	}
	res, err := eng.StartUnwalledSession(context.Background(), UnwalledSessionRequest{
		Host: client.Host{Name: "unpinned"},
		Conn: &stubConn{},
		Args: client.NewArgs{Agent: "shell"},
		ProbeWall: func(context.Context) (string, error) {
			return "", errors.New("probe timed out")
		},
	}, unwalledObs)
	if err != nil {
		t.Fatalf("StartUnwalledSession: %v", err)
	}
	if res.ResolvedArgs.WallFloor != "unknown" || res.ResolvedArgs.DowngradedFrom != "unknown" {
		t.Fatalf("probe failure downgrade metadata = (%q, %q), want (unknown, unknown)", res.ResolvedArgs.WallFloor, res.ResolvedArgs.DowngradedFrom)
	}
	if len(unwalledWarns) != 2 {
		t.Fatalf("unwalled warning IDs = %v, want [config.warning, session.wall_probe_warning]", unwalledWarns)
	}

	// ApplyUnwalledDowngrade directly returns the probe error.
	var a client.NewArgs
	perr := ApplyUnwalledDowngrade(context.Background(), nil, client.Host{Name: "unpinned"}, &a, func(context.Context) (string, error) {
		return "", errors.New("probe refused")
	})
	if perr == nil || a.WallFloor != "unknown" {
		t.Fatalf("ApplyUnwalledDowngrade = (%v, floor=%q), want error and unknown floor", perr, a.WallFloor)
	}
}

func TestSuggestNamedAndStringsPolicy(t *testing.T) {
	t.Parallel()
	things := []NamedSuggestion{
		{Name: "attach", Answers: []string{"attach", "flip"}},
		{Name: "status", Answers: []string{"status", "stat"}},
		{Name: "start", Answers: []string{"start"}},
		{Name: "stop", Answers: []string{"stop"}},
		{Name: "show", Answers: []string{"show"}},
	}
	if got := SuggestNamed("flp", things, false); len(got) != 1 || got[0] != "attach" {
		t.Fatalf("SuggestNamed(flp) = %v, want [attach]", got)
	}
	// Short 1-2 rune word with >3 prefix matches returns nil.
	if got := SuggestNamed("s", things, true); len(got) != 0 {
		t.Fatalf("SuggestNamed(s) = %v, want nil (>3 prefix matches)", got)
	}
	// Long-word prefix matching only when prefix=true.
	if got := SuggestNamed("att", things, false); len(got) != 0 {
		t.Fatalf("SuggestNamed(att, prefix=false) = %v, want nil", got)
	}
	if got := SuggestNamed("att", things, true); len(got) != 1 || got[0] != "attach" {
		t.Fatalf("SuggestNamed(att, prefix=true) = %v, want [attach]", got)
	}
	if got := SuggestStrings("gvisro", []string{"none", "process", "gvisor", "microvm"}); len(got) != 1 || got[0] != "gvisor" {
		t.Fatalf("SuggestStrings(gvisro) = %v, want [gvisor]", got)
	}
}

func TestRegisteredSessionPromptsFolderCancelTryAndInvalidHostHints(t *testing.T) {
	t.Parallel()
	eng, _ := newIsolatedEngine(t)

	// Session trust and runtime upgrade prompts are registered in Prompts() and
	// carry Command, Field, AnswerKind, and Need.
	for _, id := range []string{PromptIDTrustHost, PromptIDUpgradeRuntime} {
		want := MustPrompt(id)
		got, ok := FindPrompt(id)
		if !ok || got != want || got.Command != "new" || got.Field == "" || !got.Keep {
			t.Fatalf("FindPrompt(%q) = (%+v, %v), want registered Keep prompt on new", id, got, ok)
		}
	}
	var gotNeed string
	var gotPromptID string
	untrusted := client.Host{Name: "lab", Trusted: false}
	settings := client.Settings{Secrets: map[string]any{"API_KEY": "echo sk"}}
	_ = eng.ensureSecretGrant(context.Background(), settings, &untrusted, []string{"API_KEY"}, nil, true, FuncObserver{
		OnAsk: func(_ context.Context, q Question) (Answer, error) {
			gotPromptID = q.Prompt.ID
			gotNeed = q.Need
			return Answer{Confirmed: false}, nil
		},
	})
	if gotPromptID != PromptIDTrustHost || gotNeed == "" {
		t.Fatalf("ensureSecretGrant question = (id=%q, need=%q), want %q with non-empty Need", gotPromptID, gotNeed, PromptIDTrustHost)
	}

	// Folder-cancel error preserves bare CLI message and sets non-empty Try hint.
	var args client.NewArgs
	err := handleFolderAsk(context.Background(), "box", client.FolderQuestion{Folder: "/tmp/missing"}, &args, FuncObserver{
		OnAsk: func(_ context.Context, _ Question) (Answer, error) {
			return Answer{Confirmed: false}, nil
		},
	})
	var ee *Error
	if !errors.As(err, &ee) || ee.Kind != client.KindCancelled || ee.Message != "Cancelled. Nothing changed." {
		t.Fatalf("folder cancel err = %#v, want cancelled with canonical message", err)
	}
	if ee.SchemaError().Try == "" {
		t.Fatalf("folder cancel SchemaError().Try is empty: %+v", ee.SchemaError())
	}

	// Invalid and empty host names are suppressed / omitted in hints.
	_, err = eng.PrepareStartResources(context.Background(), client.Host{Name: ""}, client.Settings{}, StartResourceOptions{SeedDirty: true}, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Hint != brand.Name+" new --seed . --seed-dirty" {
		t.Fatalf("empty host hint = %q, want no double space", ue.Hint)
	}
	for _, badHost := range []string{"bad;rm -rf /", "-leading-dash", "has space"} {
		_, err = eng.PrepareStartResources(context.Background(), client.Host{Name: badHost}, client.Settings{}, StartResourceOptions{SeedDirty: true}, nil)
		if !errors.As(err, &ue) || strings.Contains(ue.Hint, badHost) || !strings.Contains(ue.Hint, "<host>") {
			t.Fatalf("bad host %q leaked into hint: %q", badHost, ue.Hint)
		}
	}
	if got := safeSessionAddrHint("bad;host", "abcd2345"); got != "<host>/<session>" {
		t.Fatalf("safeSessionAddrHint(invalid host) = %q, want <host>/<session>", got)
	}
	if got := safeSessionAddrHint("my-vps", "abcd2345"); got != "my-vps/abcd2345" {
		t.Fatalf("safeSessionAddrHint(valid) = %q, want my-vps/abcd2345", got)
	}
}

func TestStartAgentLoginRejectsAgentWithoutLoginCommand(t *testing.T) {
	t.Parallel()
	var dialCalled bool
	_, store := newIsolatedEngine(t)
	eng := New(Deps{
		Store: store,
		Dial: func(context.Context, client.Host, bool) (SessionConn, error) {
			dialCalled = true
			return &stubConn{}, nil
		},
	})

	aider, ok := agents.Find("aider")
	if !ok {
		t.Fatal("expected aider in agents catalog")
	}
	_, err := eng.StartAgentLogin(context.Background(), AgentLoginRequest{
		Host:  client.Host{Name: "box"},
		Agent: aider,
	}, nil)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != "no_login" || ee.Kind != client.KindUsage {
		t.Fatalf("StartAgentLogin(aider) = %#v, want Code=no_login Kind=KindUsage", err)
	}
	if dialCalled {
		t.Fatal("StartAgentLogin dialled host despite agent having no login command")
	}
	if !strings.Contains(ee.Message, "has no login of its own") || ee.Try.FormatCLI() == "" {
		t.Fatalf("StartAgentLogin(aider) message/try = (%q, %q)", ee.Message, ee.Try.FormatCLI())
	}

	// Agent with neither Login nor LoginEnv also fails with no_login and safe host hint.
	plainAgent := agents.Agent{Kind: "custom", Title: "Custom"}
	for _, tc := range []struct {
		host    string
		wantTry string
	}{
		{host: "box", wantTry: brand.Name + " run --host box custom"},
		{host: "", wantTry: brand.Name + " run --host <host> custom"},
		{host: "bad host", wantTry: brand.Name + " host ls"},
		{host: "   ", wantTry: brand.Name + " host ls"},
	} {
		_, err = eng.StartAgentLogin(context.Background(), AgentLoginRequest{
			Host:  client.Host{Name: tc.host},
			Agent: plainAgent,
		}, nil)
		if !errors.As(err, &ee) || ee.Code != "no_login" || ee.Kind != client.KindUsage {
			t.Fatalf("StartAgentLogin(custom, %q) = %#v, want no_login KindUsage", tc.host, err)
		}
		if ee.Try.FormatCLI() != tc.wantTry {
			t.Fatalf("StartAgentLogin(custom, %q) Try = %q, want %q", tc.host, ee.Try.FormatCLI(), tc.wantTry)
		}
		if _, cerr := CheckAgentLogin(plainAgent, tc.host); cerr == nil {
			t.Fatalf("CheckAgentLogin(custom, %q) = nil, want error", tc.host)
		}
	}
}

type capabilityOnlyConn struct {
	stubConn
	features    map[string]bool
	imagePins   []string
	repoOrigin  string
	trustMarked bool
}

func (c *capabilityOnlyConn) HasFeature(f string) bool { return c.features[f] }

func (c *capabilityOnlyConn) PrepareSessionImage(_ context.Context, _ client.Settings, ref string) (client.ImagePinResult, error) {
	c.imagePins = append(c.imagePins, ref)
	return client.ImagePinResult{Ref: ref, Digest: "sha256:0123456789abcdef0123456789abcdef", NewlyPinned: true}, nil
}

func (c *capabilityOnlyConn) Call(_ context.Context, op string, _ any, out any) error {
	if op == api.OpRepoInfo {
		if info, ok := out.(*api.RepoInfo); ok {
			info.Origin = c.repoOrigin
		}
	}
	return nil
}

func (c *capabilityOnlyConn) MarkHostTrusted() { c.trustMarked = true }

func TestNarrowCapabilityInterfacesWorkWithoutRawClientConn(t *testing.T) {
	t.Parallel()
	eng, _ := newIsolatedEngine(t)

	// 1. sessionImagePreparer runs without exposing *client.Conn.
	capConn := &capabilityOnlyConn{
		features:   map[string]bool{"spawn": false},
		repoOrigin: "https://github.com/acme/repo.git",
	}
	args := client.NewArgs{Image: "ghcr.io/acme/dev:latest"}
	var pinnedStep string
	if err := prepareSessionImage(context.Background(), capConn, client.Settings{}, api.LevelMicroVM, "", &args, FuncObserver{
		OnStep: func(s Step) {
			if s.ID == "session.image_pinned" {
				pinnedStep = s.Message
			}
		},
	}); err != nil {
		t.Fatalf("prepareSessionImage via interface: %v", err)
	}
	if len(capConn.imagePins) != 1 || !strings.Contains(pinnedStep, "0123456789ab") {
		t.Fatalf("image preparation skipped on interface conn: pins=%v step=%q", capConn.imagePins, pinnedStep)
	}

	// 2. rpcCaller resolves remote repo origin without exposing *client.Conn.
	if got, err := resolveRemoteRepoOrigin(context.Background(), capConn, "/work/repo", nil); err != nil || got != "github.com/acme/repo" {
		t.Fatalf("resolveRemoteRepoOrigin = (%q, %v), want (github.com/acme/repo, nil)", got, err)
	}

	// 3. OpenShellSession honours featureChecker.HasFeature("spawn") without *client.Conn.
	_, err := eng.OpenShellSession(context.Background(), OpenShellRequest{
		Host:         client.Host{Name: "box"},
		Conn:         capConn,
		Target:       client.Session{ID: "aaaa1111", Wall: &api.WallInfo{Level: api.LevelProcess}, Alive: true},
		New:          true,
		Settings:     &client.Settings{},
		SkipRemember: true,
	}, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "wall_helper_old" {
		t.Fatalf("OpenShellSession(!spawn) = %v, want wall_helper_old", err)
	}

	// 4. hostTrustMarker runs via connCap without *client.Conn.
	if tm, ok := connCap[hostTrustMarker](capConn); !ok {
		t.Fatal("connCap[hostTrustMarker] failed on capabilityOnlyConn")
	} else {
		tm.MarkHostTrusted()
	}
	if !capConn.trustMarked {
		t.Fatal("hostTrustMarker.MarkHostTrusted was not called")
	}
}
