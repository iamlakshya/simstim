package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestAskGrantsPromptAndPerHostAnswers(t *testing.T) {
	q := client.GrantQuestion{
		Repo:  "/home/me/src/app",
		File:  "." + brand.Name + "/sandbox.toml",
		Hash:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Allow: []string{"api.stripe.com", "hooks.stripe.com"},
	}

	var out bytes.Buffer
	ans, err := askGrants(testPrompts("y\nn\n", &out), "box", q, client.GrantNotAnswered)
	if err != nil {
		t.Fatalf("askGrants: %v", err)
	}
	if !ans["api.stripe.com"] || ans["hooks.stripe.com"] {
		t.Fatalf("answers = %v, want api.stripe.com=true hooks.stripe.com=false", ans)
	}
	s := out.String()
	for _, want := range []string{
		"The repository /home/me/src/app on box proposes network grants in ." + brand.Name + "/sandbox.toml (0123456789ab):",
		"api.stripe.com",
		"hooks.stripe.com",
		"Allow api.stripe.com? [y/N] ",
		"Allow hooks.stripe.com? [y/N] ",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in prompt:\n%s", want, s)
		}
	}

	// Changed wording when a previous answer existed for another hash.
	out.Reset()
	ans, err = askGrants(testPrompts("\n\n", &out), "box", q, client.GrantChanged)
	if err != nil {
		t.Fatalf("askGrants changed: %v", err)
	}
	if ans["api.stripe.com"] || ans["hooks.stripe.com"] {
		t.Fatalf("default answers = %v, want all false", ans)
	}
	if !strings.Contains(out.String(), "changed after you answered for it (0123456789ab):") {
		t.Errorf("missing changed wording:\n%s", out.String())
	}

	// EOF cancels cleanly.
	out.Reset()
	if _, err := askGrants(testPrompts("", &out), "box", q, client.GrantNotAnswered); !isCancel(err) {
		t.Errorf("EOF err = %v, want cancel", err)
	}
}

func TestStartSessionHandlesGrantQuestionNoInputAndInteractive(t *testing.T) {
	const (
		repo = "/home/me/src/app"
		h1   = "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff"
		h2   = "ffff00001111222233334444555566667777888899990000aaaabbbbccccdddd"
	)

	t.Run("input off declines proposals with note and does not persist", func(t *testing.T) {
		hosttest.New(t)
		_, tr := withFake(t, nil)
		if err := client.SaveHosts(context.Background(), []client.Host{{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}}); err != nil {
			t.Fatal(err)
		}
		qData, _ := json.Marshal(api.GrantQuestion{
			Repo:  repo,
			File:  "." + brand.Name + "/sandbox.toml",
			Hash:  h1,
			Allow: []string{"api.stripe.com"},
		})
		tr.Fail("new", &proto.Error{Code: api.CodeGrantQuestion, Message: "needs grant answer", Hint: "Answer.", Data: qData})
		var seen []api.NewArgs
		tr.OnNew = func(a api.NewArgs) {
			seen = append(seen, a)
			if a.GrantHash == h1 && !a.GrantAnswers["api.stripe.com"] {
				tr.Fail("new", nil)
				tr.Answers = map[string]any{
					"new": api.SessionInfo{
						ID:    "fake2",
						Name:  "app",
						Agent: "shell",
						State: api.StateWorking,
						Notes: []string{`.` + brand.Name + `/sandbox.toml asked for sandbox.preset = "open", which would loosen balanced; ignored`},
					},
				}
			}
		}

		h, err := client.FindHost("box")
		if err != nil {
			t.Fatal(err)
		}
		conn, err := client.Dial(context.Background(), h, true)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		t.Setenv(noInputEnv, "1")

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, stderr := captureOutput(t, func() {
			//nolint:contextcheck // startSession takes ctx from its command
			s, err := startSession(sessionCmd(ctx), conn, h, client.NewArgs{Cwd: repo, Wall: api.LevelProcess})
			if err != nil {
				t.Fatalf("startSession: %v", err)
			}
			if s == nil || s.ID != "fake2" {
				t.Fatalf("session = %+v", s)
			}
		})
		if len(seen) != 2 || seen[1].GrantHash != h1 || seen[1].GrantAnswers["api.stripe.com"] {
			t.Fatalf("new requests = %+v", seen)
		}
		if !strings.Contains(stderr, "Skipping proposed network grants") || !strings.Contains(stderr, "111122223333") {
			t.Errorf("missing skip note on stderr:\n%s", stderr)
		}
		if !strings.Contains(stderr, `sandbox.preset = "open"`) {
			t.Errorf("missing ignored-open note on stderr:\n%s", stderr)
		}
		if got := client.LoadGrantAnswers("box"); len(got.Records) != 0 {
			t.Errorf("no-input decline should not persist to grant-trust.json: %+v", got.Records)
		}
	})

	t.Run("interactive remembers hash and re-asks on hash change", func(t *testing.T) {
		hosttest.New(t)
		withSignal(t)
		_, tr := withFake(t, nil)
		if err := client.SaveHosts(context.Background(), []client.Host{{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}}); err != nil {
			t.Fatal(err)
		}
		currentHash := h1
		setQuestion := func(hash string) {
			qData, _ := json.Marshal(api.GrantQuestion{
				Repo:  repo,
				File:  "." + brand.Name + "/sandbox.toml",
				Hash:  hash,
				Allow: []string{"api.stripe.com"},
			})
			tr.Fail("new", &proto.Error{Code: api.CodeGrantQuestion, Message: "needs grant answer", Hint: "Answer.", Data: qData})
		}
		setQuestion(currentHash)
		var seen []api.NewArgs
		tr.OnNew = func(a api.NewArgs) {
			seen = append(seen, a)
			matched := false
			if a.GrantHash != "" {
				_, ok := a.GrantAnswers["api.stripe.com"]
				matched = a.GrantHash == currentHash && ok
			} else if rec, ok := a.GrantTrust[repo]; ok {
				_, has := rec.Answers["api.stripe.com"]
				matched = rec.Hash == currentHash && has
			}
			if matched {
				tr.Fail("new", nil)
			} else {
				setQuestion(currentHash)
			}
		}

		h, err := client.FindHost("box")
		if err != nil {
			t.Fatal(err)
		}
		conn, err := client.Dial(context.Background(), h, true)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		t.Setenv(noInputEnv, "")

		term := hosttest.NewTerminal(t, 100, 30)
		oldIn, oldOut, oldErr := os.Stdin, os.Stdout, os.Stderr
		os.Stdin, os.Stdout, os.Stderr = term.TTY, term.TTY, term.TTY
		defer func() { os.Stdin, os.Stdout, os.Stderr = oldIn, oldOut, oldErr }()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		term.Type("y\n")
		if _, err := startSession(sessionCmd(ctx), conn, h, client.NewArgs{Cwd: repo, Wall: api.LevelProcess}); err != nil {
			t.Fatalf("first interactive startSession: %v", err)
		}
		term.WaitFor("Allow api.stripe.com? [y/N] ")

		saved := client.LoadGrantAnswers("box")
		if saved.Records[repo].Hash != h1 || !saved.Records[repo].Answers["api.stripe.com"] {
			t.Fatalf("saved grant-trust = %+v", saved)
		}

		// Second start with same hash succeeds in one call via GrantTrust without prompting.
		before := len(seen)
		if _, err := startSession(sessionCmd(ctx), conn, h, client.NewArgs{Cwd: repo, Wall: api.LevelProcess}); err != nil {
			t.Fatalf("second startSession same hash: %v", err)
		}
		if len(seen) != before+1 {
			t.Fatalf("expected 1 RPC for remembered hash, got %d", len(seen)-before)
		}

		// Changing file hash forces a new prompt mentioning the change.
		currentHash = h2
		setQuestion(currentHash)
		term.Type("n\n")
		if _, err := startSession(sessionCmd(ctx), conn, h, client.NewArgs{Cwd: repo, Wall: api.LevelProcess}); err != nil {
			t.Fatalf("third startSession changed hash: %v", err)
		}
		term.WaitFor("changed after you answered for it (ffff00001111):")
		saved = client.LoadGrantAnswers("box")
		if saved.Records[repo].Hash != h2 || saved.Records[repo].Answers["api.stripe.com"] {
			t.Fatalf("updated grant-trust = %+v, want h2=false", saved)
		}
	})
}
