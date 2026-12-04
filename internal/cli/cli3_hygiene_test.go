package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/ring"
)

func TestTailBufferBoundsAndKeepsTrailingBytes(t *testing.T) {
	b := ring.NewTailBuffer(8)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				_, _ = b.Write([]byte("abcd"))
				_ = b.String()
			}
		}()
	}
	wg.Wait()
	if got := len(b.String()); got != 8 {
		t.Fatalf("len after concurrent writes = %d, want 8", got)
	}

	b2 := ring.NewTailBuffer(6)
	_, _ = b2.Write([]byte("01234"))
	_, _ = b2.Write([]byte("56789"))
	if got := b2.String(); got != "456789" {
		t.Fatalf("tailBuffer = %q, want %q", got, "456789")
	}
	_, _ = b2.Write([]byte("abcdefghij"))
	if got := b2.String(); got != "efghij" {
		t.Fatalf("tailBuffer after oversized write = %q, want %q", got, "efghij")
	}
}

func TestForgetSessionsByHostBulkRemovesAndKeepsRest(t *testing.T) {
	st := client.NewStore(client.Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})
	st.RememberSession("box1", client.Session{ID: "aaaa2345", Name: "one"})
	st.RememberSession("box1", client.Session{ID: "bbbb2345", Name: "two"})
	st.RememberSession("box1", client.Session{ID: "cccc2345", Name: "three"})
	st.RememberSession("box2", client.Session{ID: "dddd2345", Name: "four"})
	st.RememberSession("box2", client.Session{ID: "eeee2345", Name: "five"})

	st.ForgetSessionsByHost(map[string][]string{
		"box1": {"aaaa2345", "cccc2345"},
		"box2": {"dddd2345"},
	})
	got := st.LoadSessionCache()
	if len(got.Sessions["box1"]) != 1 || got.Sessions["box1"][0].ID != "bbbb2345" {
		t.Fatalf("box1 remaining = %+v, want [bbbb2345]", got.Sessions["box1"])
	}
	if len(got.Sessions["box2"]) != 1 || got.Sessions["box2"][0].ID != "eeee2345" {
		t.Fatalf("box2 remaining = %+v, want [eeee2345]", got.Sessions["box2"])
	}
}

func TestRefreshMirroredResumeArgsSurfacesPrepareError(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Exceed the 1 MiB mirrored settings file limit so PrepareMirrorRefresh fails.
	oversized := bytes.Repeat([]byte("a"), (1<<20)+128)
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), oversized, 0o600); err != nil {
		t.Fatal(err)
	}

	_, tr := withFake(t, nil)
	tr.Features = []string{api.FeatureMirror}
	h := client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-1"}}
	conn, err := client.Dial(context.Background(), h, false)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	var args client.ResumeArgs
	err = engine.New(engine.Deps{}).PopulateMirrorRefresh(context.Background(), client.Session{
		ID:    "abcd2345",
		Agent: "claude",
		Wall:  &api.WallInfo{Level: api.LevelGVisor, GuestHome: api.DefaultGuestHome},
	}, conn.HasFeature(api.FeatureMirror), &args)
	if err == nil {
		t.Fatal("PopulateMirrorRefresh returned nil for oversized mirrored settings, want error")
	}
	if args.RefreshMirror {
		t.Fatal("RefreshMirror set to true despite error")
	}
}

func TestTerminalSanitisationAndRewindHints(t *testing.T) {
	t.Run("probe cleans XTVERSION and terminal env", func(t *testing.T) {
		t.Setenv("TERM", "xterm\x1b[31m-evil")
		t.Setenv("COLORTERM", "truecolor\r\x07")
		t.Setenv("TERM_PROGRAM", "MyTerm\x07")
		rep := parseTerminalProbeReply([]byte("\x1bP>|MyTerm\x07\u009b31m 1.0\x1b\\"))
		for _, c := range rep.caps {
			if strings.ContainsAny(c.detail, "\x1b\x07\r\u009b") {
				t.Errorf("capability %q detail contains raw control chars: %q", c.id, c.detail)
			}
		}
	})

	t.Run("policy format cleans snapshot and decision fields", func(t *testing.T) {
		var buf bytes.Buffer
		if err := printPolicySnapshot(&buf, api.PolicySnapshot{
			Level:        "gvisor\x1b[31m",
			Preset:       "balanced\x07",
			Unknown:      "deny\r",
			Profile:      "prof\x1b]0;pwn\x07",
			RepoSections: []string{"github.com/a/b\x1b[2J"},
			ValueSources: map[string]string{"sandbox.wall": "host:box\x07"},
			LockedKeys:   map[string]string{"network.lan\x07": "all\x1b[31m"},
			Rules: []api.PolicyRule{
				{ID: "r1", Action: "allow", Door: "net", Target: "api.anthropic.com", Layer: "all", Tools: []string{"web_fetch\x1b[31m"}},
			},
		}); err != nil {
			t.Fatalf("printPolicySnapshot: %v", err)
		}
		if err := printPolicyCheck(&buf, grant.Decision{
			Action: "deny\x1b[31m",
			Door:   "net\x07",
			Target: "example.com",
			RuleID: "r1\r",
			Rule:   "deny",
			Layer:  "host:box\x1b[2J",
		}); err != nil {
			t.Fatalf("printPolicyCheck: %v", err)
		}
		if strings.ContainsAny(buf.String(), "\x1b\x07\r") {
			t.Fatalf("policy output contains raw control chars: %q", buf.String())
		}
	})

	t.Run("rewind cleans checkpoint fields and uses typedAddress in hints", func(t *testing.T) {
		var buf bytes.Buffer
		writeCheckpointList(&buf, "box", client.Session{ID: "abcd2345", Name: "work"}, api.CheckpointsResult{
			Checkpoints: []api.CheckpointMeta{{
				Index: 1,
				Name:  "cp\x1b[31m1",
				Refs:  map[string]string{"main\x07": "1234567\x1b[2J"},
			}},
		})
		if strings.ContainsAny(buf.String(), "\x1b\x07") {
			t.Fatalf("checkpoint list contains raw control chars: %q", buf.String())
		}
		for _, line := range diffCheckpointRefs(map[string]string{"feat\x1b[31m": "aaaaaaa"}, map[string]string{"feat\x1b[31m": "bbbbbbb\x07"}) {
			if strings.ContainsAny(line, "\x1b\x07") {
				t.Fatalf("checkpoint diff contains raw control chars: %q", line)
			}
		}

		_, errOut, code := mainRun(t, "rewind", "bad host;rm -rf /", "1", "--list")
		if code == 0 {
			t.Fatal("expected usage error for rewind --list with index")
		}
		if strings.Contains(errOut, "rm -rf") || !strings.Contains(errOut, "<host>/<ID>") {
			t.Fatalf("rewind --list conflict hint leaked raw input: %q", errOut)
		}

		_, errOut, code = mainRun(t, "rewind", "bad host;rm -rf /", "0")
		if code == 0 {
			t.Fatal("expected usage error for rewind checkpoint 0")
		}
		if strings.Contains(errOut, "rm -rf") || !strings.Contains(errOut, "<host>/<ID>") {
			t.Fatalf("rewind bad index hint leaked raw input: %q", errOut)
		}
	})

	t.Run("printLeftoverSessionMachine cleans error and metadata", func(t *testing.T) {
		var errBuf bytes.Buffer
		cmd := Root()
		attachIO(cmd, &IOStreams{In: strings.NewReader(""), Out: &bytes.Buffer{}, ErrOut: &errBuf})
		printLeftoverSessionMachine(cmd, client.Host{
			Name:    "m-box\x1b[31m",
			Machine: &client.Machine{Provider: "e2b\x07", ID: "sb-1\x1b[2J"},
		}, errors.New("api failed\x1b[31m"))
		if strings.ContainsAny(errBuf.String(), "\x1b\x07") {
			t.Fatalf("leftover machine output contains raw control chars: %q", errBuf.String())
		}
	})
}

func TestSessionObserverHidesUntrackedSeedInJSONAndCleansRepo(t *testing.T) {
	ev := engine.Step{
		ID: "seed",
		Detail: map[string]any{
			"seed_progress": client.SeedProgress{
				Kind:  client.SeedProgressUntracked,
				Repo:  "repo\x1b[31m-name",
				Files: []string{"a.txt"},
			},
		},
	}

	// JSON mode must emit nothing on stderr for untracked-seed progress.
	var errJSON bytes.Buffer
	cmdJSON := Root()
	cmdJSON.Flags().Bool("json", true, "")
	attachIO(cmdJSON, &IOStreams{In: strings.NewReader(""), Out: &bytes.Buffer{}, ErrOut: &errJSON})
	sessionObserver(cmdJSON).Step(ev)
	if errJSON.Len() != 0 {
		t.Fatalf("seed progress leaked to stderr in --json mode: %q", errJSON.String())
	}

	// Text mode cleans ev.Repo before writing to stderr.
	var errText bytes.Buffer
	cmdText := Root()
	attachIO(cmdText, &IOStreams{In: strings.NewReader(""), Out: &bytes.Buffer{}, ErrOut: &errText})
	sessionObserver(cmdText).Step(ev)
	if !strings.Contains(errText.String(), "Sending 1 untracked file(s) from repo[31m-name:") || strings.Contains(errText.String(), "\x1b") {
		t.Fatalf("text seed progress = %q, want cleaned repo name without ESC", errText.String())
	}

	// Raw runtime/mirror progress lines without say=true must also stay silent under --json.
	rawEv := engine.Step{
		ID:      "session.runtime",
		Message: "Installing runtime...",
		Detail:  map[string]any{"raw_line": true},
	}
	errJSON.Reset()
	sessionObserver(cmdJSON).Step(rawEv)
	if errJSON.Len() != 0 {
		t.Fatalf("raw_line step leaked to stderr in --json mode: %q", errJSON.String())
	}
	errText.Reset()
	sessionObserver(cmdText).Step(rawEv)
	if strings.TrimSpace(errText.String()) != "Installing runtime..." {
		t.Fatalf("text raw_line step = %q, want %q", errText.String(), "Installing runtime...\n")
	}
}

func TestListAllBoundsHostFanout(t *testing.T) {
	total := maxHostFanout + 8
	hosts := make([]client.Host, total)
	for i := range total {
		hosts[i] = client.Host{
			Name:    fmt.Sprintf("box-%02d", i),
			Machine: &client.Machine{Provider: "fake", ID: fmt.Sprintf("fake-%02d", i)},
		}
	}
	client.RegisterProvider("fake", func(client.Host) (client.Lifecycle, error) {
		return clienttest.NewMachine(client.MachineRunning, &clienttest.Transport{}), nil
	})
	t.Cleanup(func() { client.RegisterProvider("fake", nil) })

	var active, peak atomic.Int32
	origList := listSessions
	listSessions = func(_ context.Context, _ *client.Conn) ([]client.Session, error) {
		cur := active.Add(1)
		for {
			prev := peak.Load()
			if cur <= prev || peak.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		active.Add(-1)
		return nil, nil
	}
	t.Cleanup(func() { listSessions = origList })

	res := listAll(context.Background(), hosts)
	if len(res) != total {
		t.Fatalf("len(results) = %d, want %d", len(res), total)
	}
	if got := int(peak.Load()); got > maxHostFanout {
		t.Fatalf("peak concurrent listAll calls = %d, want <= %d", got, maxHostFanout)
	}
}

func TestPluginForwardsDebugCatsAndRejectsInvalidDebug(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell plugin test")
	}
	pluginDir := t.TempDir()
	installTestPlugin(t, pluginDir, brand.Name+"-dbg", `printf 'DBG|%s|%s\n' "$`+diag.EnvCats()+`" "$`+diag.EnvFile()+`"`)
	t.Setenv("PATH", pluginDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv(diag.EnvCats(), "")
	t.Setenv(diag.EnvFile(), "")

	var out, errOut bytes.Buffer
	code := MainWithIO([]string{"--debug=attach,net", "--debug-file=/tmp/trace.jsonl", "dbg"}, &IOStreams{
		In:     strings.NewReader(""),
		Out:    &out,
		ErrOut: &errOut,
	})
	if code != 0 {
		t.Fatalf("--debug=attach,net dbg exit = %d, err=%q", code, errOut.String())
	}
	if got, want := out.String(), "DBG|attach,net|/tmp/trace.jsonl\n"; got != want {
		t.Fatalf("plugin env output = %q, want %q", got, want)
	}

	out.Reset()
	errOut.Reset()
	code = MainWithIO([]string{"--debug", "dbg"}, &IOStreams{
		In:     strings.NewReader(""),
		Out:    &out,
		ErrOut: &errOut,
	})
	if code != 0 || out.String() != "DBG|"+diag.CatList+"|\n" {
		t.Fatalf("--debug dbg: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = MainWithIO([]string{"--debug=notacat", "dbg"}, &IOStreams{
		In:     strings.NewReader(""),
		Out:    &out,
		ErrOut: &errOut,
	})
	if code != 2 || out.Len() != 0 {
		t.Fatalf("invalid --debug=notacat: code=%d out=%q err=%q, want code 2 and plugin not run", code, out.String(), errOut.String())
	}
}
