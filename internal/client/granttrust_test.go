package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestGrantTrustRoundTripAndHashChange(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	// Missing file returns empty answers with no warning.
	empty := LoadGrantAnswers("my-vps")
	if empty.Warning != nil || len(empty.Records) != 0 {
		t.Fatalf("initial LoadGrantAnswers = %+v", empty)
	}

	const repo = "/home/dev/src/app"
	const h1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const h2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	warn, err := RememberGrants("my-vps", repo, h1, map[string]bool{
		"api.stripe.com":   true,
		"hooks.stripe.com": false,
	})
	if err != nil || warn != nil {
		t.Fatalf("RememberGrants: warn=%v err=%v", warn, err)
	}

	got := LoadGrantAnswers("my-vps")
	if got.Warning != nil {
		t.Fatalf("LoadGrantAnswers warning: %v", got.Warning)
	}
	rec, ok := got.Records[repo]
	if !ok || rec.Hash != h1 || !rec.Answers["api.stripe.com"] || rec.Answers["hooks.stripe.com"] {
		t.Fatalf("loaded record = %+v, ok=%v", rec, ok)
	}

	var args NewArgs
	got.Apply(&args)
	if args.GrantTrust[repo].Hash != h1 || !args.GrantTrust[repo].Answers["api.stripe.com"] {
		t.Fatalf("Apply produced %+v", args.GrantTrust)
	}

	qSame := GrantQuestion{Repo: repo, File: ".x/sandbox.toml", Hash: h1, Allow: []string{"api.stripe.com"}}
	qNew := GrantQuestion{Repo: repo, File: ".x/sandbox.toml", Hash: h2, Allow: []string{"api.stripe.com"}}
	if got.Past(qSame) != GrantNotAnswered {
		t.Errorf("Past(same hash) = %v, want GrantNotAnswered", got.Past(qSame))
	}
	if got.Past(qNew) != GrantChanged {
		t.Errorf("Past(new hash) = %v, want GrantChanged", got.Past(qNew))
	}

	answered := AnswerGrants(args, qNew, map[string]bool{"api.stripe.com": true})
	if answered.GrantHash != h2 || !answered.GrantAnswers["api.stripe.com"] {
		t.Fatalf("AnswerGrants = hash:%s answers:%v", answered.GrantHash, answered.GrantAnswers)
	}
	if got := ShortGrantHash(h1); got != "0123456789ab" {
		t.Errorf("ShortGrantHash = %q, want 0123456789ab", got)
	}
}

func TestGrantTrustMovesCorruptFileAsideAndRecovers(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if err := os.MkdirAll(StateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(StateDir(), "grant-trust.json")
	if err := os.WriteFile(p, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := LoadGrantAnswers("my-vps")
	if got.Warning == nil || len(got.Records) != 0 {
		t.Fatalf("corrupt LoadGrantAnswers = %+v, want warning and empty records", got)
	}
	if _, err := os.Stat(p + ".bad"); err != nil {
		t.Fatalf("expected %s.bad to exist: %v", p, err)
	}

	// Second corruption keeps .bad and uses .bad.1 during RememberGrants.
	if err := os.WriteFile(p, []byte("{corrupt-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	warn, err := RememberGrants("my-vps", "/work/app", "abcd1234", map[string]bool{"api.stripe.com": true})
	if err != nil || warn == nil {
		t.Fatalf("RememberGrants after second corruption: warn=%v err=%v", warn, err)
	}
	if _, err := os.Stat(p + ".bad.1"); err != nil {
		t.Fatalf("expected %s.bad.1 to exist: %v", p, err)
	}
	after := LoadGrantAnswers("my-vps")
	if after.Warning != nil || after.Records["/work/app"].Hash != "abcd1234" {
		t.Fatalf("after recovery: %+v", after)
	}
}

func TestGrantTrustCancellationAndConcurrentSaves(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	warn, err := RememberGrantsContext(ctx, "my-vps", "/work/a", "h1", map[string]bool{"api.stripe.com": true})
	if !errors.Is(err, context.Canceled) || warn != nil {
		t.Fatalf("cancelled RememberGrantsContext = warn:%v err:%v", warn, err)
	}
	if got := LoadGrantAnswers("my-vps"); len(got.Records) != 0 {
		t.Fatalf("cancelled write persisted data: %+v", got.Records)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, tc := range []struct{ repo, hash string }{
		{"/work/one", "h1"},
		{"/work/two", "h2"},
	} {
		wg.Add(1)
		go func(repo, hash string) {
			defer wg.Done()
			_, err := RememberGrants("my-vps", repo, hash, map[string]bool{"api.stripe.com": true})
			errs <- err
		}(tc.repo, tc.hash)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent RememberGrants: %v", err)
		}
	}
	got := LoadGrantAnswers("my-vps")
	if got.Records["/work/one"].Hash != "h1" || got.Records["/work/two"].Hash != "h2" {
		t.Fatalf("concurrent saves lost an answer: %+v", got.Records)
	}
}
