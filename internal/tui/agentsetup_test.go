package tui

import (
	"context"
	"maps"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestNewSessionGetsTheHostsSecrets(t *testing.T) {
	hs := home(t, 80, 24)
	hs.be.secrets = map[string]api.Secret{"ANTHROPIC_API_KEY": "sk-test-value"}
	hs.key("n", "enter")
	hasCall(t, hs.be, "secrets atlas-dev")
	// The fake records the value as fmt prints it: redacted.
	hasCall(t, hs.be, "new atlas-dev secret ANTHROPIC_API_KEY=[redacted]")
	if len(hs.be.attached) != 1 {
		t.Fatal("the session did not start")
	}
	for _, c := range hs.be.callList() {
		if strings.Contains(c, "sk-test-value") {
			t.Fatalf("a secret was printed: %s", c)
		}
	}
}

func TestNewSessionSecretError(t *testing.T) {
	hs := home(t, 80, 24)
	hs.be.secretErr = &client.UserError{Msg: "the command of the secret ANTHROPIC_API_KEY failed (exit code 1)", Hint: "Run the command of ANTHROPIC_API_KEY from config.toml yourself, to see what it says."}
	hs.key("n", "enter")
	for _, c := range hs.be.callList() {
		if strings.HasPrefix(c, "new atlas-dev") {
			t.Fatalf("a session started without its secret: %s", c)
		}
	}
	p := hs.m.prompt
	if p == nil || p.err == nil || p.starting {
		t.Fatalf("the error is not on the prompt: %+v", p)
	}
	if out := plainScreen(hs.m); !strings.Contains(out, "secret ANTHROPIC_API_KEY failed") {
		t.Fatalf("the error is not shown:\n%s", out)
	}
}

func TestMissingSecretsShow(t *testing.T) {
	be := labBackend()
	st := be.state["atlas-dev"]
	st.sessions[2].MissingSecrets = []string{"OPENAI_API_KEY"}
	hs := newHarness(t, be, 100, 24)
	hs.m.motion = false
	hs.key("enter", "down")
	if hs.m.sel.id != "s3" {
		t.Fatalf("selected %v", hs.m.sel)
	}
	if out := plainScreen(hs.m); !strings.Contains(out, "started without its secrets: OPENAI_API_KEY") {
		t.Fatalf("the launcher does not say the session has no secrets:\n%s", out)
	}
}

// SetupAnswers returns a copy of the answers kept for host, as the client's
// file would give them, and the warning of a file that did not parse, once.
func (b *fakeBackend) SetupAnswers(host string) client.SetupAnswers {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.trust[host]
	out := client.SetupAnswers{Refused: maps.Clone(s.Refused), Hashes: maps.Clone(s.Hashes), Trusted: maps.Clone(s.Trusted), Warning: b.trustWarn}
	b.trustWarn = nil
	return out
}

// RememberSetup keeps an answer as the client's file does: a yes with its
// hash, which removes a no, and a no, which removes a yes. It returns the
// warning of a file that did not parse while the answer was kept, once.
func (b *fakeBackend) RememberSetup(ctx context.Context, host, repo string, run bool, hash string) (*client.UserError, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.record("remember %s %s run=%v hash=%s", host, repo, run, hash)
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := b.trust[host]
	s.Refused, s.Trusted, s.Hashes = maps.Clone(s.Refused), maps.Clone(s.Trusted), maps.Clone(s.Hashes)
	for _, m := range []*map[string]bool{&s.Refused, &s.Trusted} {
		if *m == nil {
			*m = map[string]bool{}
		}
	}
	if s.Hashes == nil {
		s.Hashes = map[string]string{}
	}
	delete(s.Refused, repo)
	delete(s.Trusted, repo)
	delete(s.Hashes, repo)
	if !run {
		s.Refused[repo] = false
	} else {
		s.Trusted[repo] = true
		if hash != "" {
			s.Hashes[repo] = hash
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b.trust == nil {
		b.trust = map[string]client.SetupAnswers{}
	}
	b.trust[host] = s
	warn := b.rememberWarn
	b.rememberWarn = nil
	return warn, nil
}

func (b *fakeBackend) GrantAnswers(host string) client.GrantAnswers {
	b.mu.Lock()
	defer b.mu.Unlock()
	g := b.grantTrust[host]
	out := client.GrantAnswers{Warning: b.grantWarn}
	b.grantWarn = nil
	if len(g.Records) > 0 {
		out.Records = make(map[string]client.GrantRecord, len(g.Records))
		for repo, rec := range g.Records {
			out.Records[repo] = client.GrantRecord{Hash: rec.Hash, Answers: maps.Clone(rec.Answers)}
		}
	}
	return out
}

func (b *fakeBackend) RememberGrants(ctx context.Context, host, repo, hash string, answers map[string]bool) (*client.UserError, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.record("remember-grants %s %s hash=%s answers=%v", host, repo, hash, answers)
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b.grantTrust == nil {
		b.grantTrust = map[string]client.GrantAnswers{}
	}
	g := b.grantTrust[host]
	if g.Records == nil {
		g.Records = map[string]client.GrantRecord{}
	}
	g.Records[repo] = client.GrantRecord{Hash: hash, Answers: maps.Clone(answers)}
	b.grantTrust[host] = g
	warn := b.rememberWarn
	b.rememberWarn = nil
	return warn, nil
}

func (b *fakeBackend) Secrets(_ context.Context, h client.Host) (map[string]api.Secret, error) {
	b.record("secrets %s", h.Name)
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.secrets, b.secretErr
}

// SessionSecrets fetches the named secrets from the same pretend config.
func (b *fakeBackend) SessionSecrets(_ context.Context, _ client.Host, names []string) (map[string]api.Secret, error) {
	if len(names) == 0 {
		return nil, nil
	}
	b.record("secrets %v", names)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.secretErr != nil {
		return nil, b.secretErr
	}
	out := map[string]api.Secret{}
	for _, n := range names {
		v, ok := b.secrets[n]
		if !ok {
			return nil, &client.UserError{Msg: "no secret named " + n + " in config.toml", Hint: "Add it under [secrets]."}
		}
		out[n] = v
	}
	return out, nil
}
