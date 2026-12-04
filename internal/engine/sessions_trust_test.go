package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/client"
)

func makeTestSSHSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestEnsureSecretGrantRefusesConcurrentPinChange(t *testing.T) {
	t.Parallel()
	_, st := newIsolatedEngine(t)
	ctx := context.Background()
	h := client.Host{Name: "box", SSH: "dev@host-a", Trusted: false}
	if err := st.SaveHosts(ctx, []client.Host{h}); err != nil {
		t.Fatal(err)
	}
	pinPath, err := st.PinPath("box")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(pinPath), 0o700); err != nil {
		t.Fatal(err)
	}
	sig1 := makeTestSSHSigner(t)
	sig2 := makeTestSSHSigner(t)
	writePin := func(sig ssh.Signer) {
		line := "box " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sig.PublicKey()))) + "\n"
		if err := os.WriteFile(pinPath, []byte(line), 0o600); err != nil {
			t.Errorf("write pin: %v", err)
		}
	}
	writePin(sig1)

	dialed := 0
	eng := New(Deps{
		Store: st,
		Dial: func(context.Context, client.Host, bool) (SessionConn, error) {
			dialed++
			return &stubConn{}, nil
		},
	})
	settings := client.Settings{Secrets: map[string]any{"TOK": "echo secret"}}
	err = eng.EnsureSecretGrant(ctx, settings, &h, []string{"TOK"}, nil, true, FuncObserver{
		OnAsk: func(context.Context, Question) (Answer, error) {
			writePin(sig2)
			return Answer{Confirmed: true}, nil
		},
	})
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != "host_changed" || ee.Kind != client.KindRefused {
		t.Fatalf("EnsureSecretGrant after pin swap = %#v, want host_changed KindRefused", err)
	}
	if dialed != 0 {
		t.Fatalf("verifyHostBeforeTrust dialed after pin swap: %d", dialed)
	}
	cur, ferr := st.FindHost("box")
	if ferr != nil || cur.Trusted {
		t.Fatalf("saved host after pin swap = (%+v, %v), want Trusted=false", cur, ferr)
	}
}
