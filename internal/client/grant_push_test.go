package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParsePushTarget(t *testing.T) {
	got, err := ParsePushTarget("https://GitHub.com/Acme/App.git")
	if err != nil {
		t.Fatalf("ParsePushTarget: %v", err)
	}
	if got.Host != "github.com" || got.Path != "acme/app" || got.Canonical != "github.com/acme/app" {
		t.Fatalf("unexpected target: %+v", got)
	}

	for _, bad := range []string{"", "github.com", "github.com/onlyowner", "github.com/acme/*", "*.github.com/a/b", "github.com/a/../b"} {
		_, err := ParsePushTarget(bad)
		if err == nil {
			t.Fatalf("ParsePushTarget(%q) succeeded, want error", bad)
		}
		var ue *UserError
		if !errors.As(err, &ue) || ue.Kind != KindUsage || ue.Hint == "" {
			t.Fatalf("ParsePushTarget(%q) err = %v, want KindUsage UserError with Hint", bad, err)
		}
	}
}

func TestCheckPushGrantGitHubAndGitLab(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var ghHits atomic.Int64
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghHits.Add(1)
		switch r.URL.Path {
		case "/repos/acme/public-repo":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"private":false,"visibility":"public"}`))
		case "/repos/acme/private-repo":
			if r.Header.Get("Authorization") != "Bearer secret-gh-token" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"private":true,"visibility":"private"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	glSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.RawPath {
		case "/api/v4/projects/org%2Fpub":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"visibility":"public"}`))
		case "/api/v4/projects/org%2Fsub%2Fpriv":
			if r.Header.Get("PRIVATE-TOKEN") != "secret-gl-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"visibility":"private"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer glSrv.Close()

	base := map[string]string{
		"github.com": ghSrv.URL,
		"gitlab.com": glSrv.URL,
	}

	// 1. Public GitHub repo without --public fails with grant_public (KindRefused, exit 5).
	_, err := CheckPushGrant(ctx, "github.com/acme/public-repo", PushCheckOptions{
		ScopeHint: "--in devbox/auth-fix",
		APIBase:   base,
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "grant_public" || ue.Kind != KindRefused || HostKind(ue.Code) != KindRefused {
		t.Fatalf("public GitHub repo err = %v, want grant_public KindRefused", err)
	}
	if !strings.Contains(ue.Hint, "--public") || !strings.Contains(ue.Hint, "github.com/acme/public-repo") {
		t.Fatalf("public GitHub repo hint missing --public: %q", ue.Hint)
	}

	// 2. Public GitHub repo WITH --public succeeds without hitting API.
	before := ghHits.Load()
	res, err := CheckPushGrant(ctx, "github.com/acme/public-repo", PushCheckOptions{
		Public:  true,
		APIBase: base,
	})
	if err != nil {
		t.Fatalf("public GitHub repo with --public: %v", err)
	}
	if !res.Public || res.Target.Canonical != "github.com/acme/public-repo" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if ghHits.Load() != before {
		t.Fatalf("--public should skip forge visibility query")
	}

	// 3. Private GitHub repo without token returns 404 -> fails closed (grant_public).
	if _, err := CheckPushGrant(ctx, "github.com/acme/private-repo", PushCheckOptions{APIBase: base}); !errors.As(err, &ue) || ue.Code != "grant_public" || ue.Kind != KindRefused {
		t.Fatalf("unverified private GitHub repo err = %v, want grant_public KindRefused", err)
	}

	// 4. Private GitHub repo WITH token succeeds.
	res, err = CheckPushGrant(ctx, "github.com/acme/private-repo", PushCheckOptions{
		Token:   "secret-gh-token",
		APIBase: base,
	})
	if err != nil || res.Public || !res.Verified {
		t.Fatalf("verified private GitHub repo = (%+v, %v), want verified private", res, err)
	}

	// 5. Public GitLab repo refused; nested private GitLab repo passes with token.
	if _, err := CheckPushGrant(ctx, "gitlab.com/org/pub", PushCheckOptions{APIBase: base}); !errors.As(err, &ue) || ue.Code != "grant_public" || ue.Kind != KindRefused {
		t.Fatalf("public GitLab repo err = %v, want grant_public KindRefused", err)
	}
	res, err = CheckPushGrant(ctx, "gitlab.com/org/sub/priv", PushCheckOptions{
		Token:   "secret-gl-token",
		APIBase: base,
	})
	if err != nil || res.Public || !res.Verified {
		t.Fatalf("verified private GitLab repo = (%+v, %v), want verified private", res, err)
	}

	// 6. Unknown forge host fails closed without --public, succeeds with --public.
	if _, err := CheckPushGrant(ctx, "git.example.com/team/app", PushCheckOptions{}); !errors.As(err, &ue) || ue.Code != "grant_public" || ue.Kind != KindRefused {
		t.Fatalf("unknown forge without --public err = %v, want grant_public KindRefused", err)
	}
	if _, err := CheckPushGrant(ctx, "git.example.com/team/app", PushCheckOptions{Public: true}); err != nil {
		t.Fatalf("unknown forge with --public: %v", err)
	}
}

type brokenBodyRoundTripper struct {
	err error
}

func (b brokenBodyRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(&failAfterReader{data: []byte(`{"private":`), err: b.err}),
	}, nil
}

func TestCheckPushGrantRefusesCrossHostRedirectAndBodyReadErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var attackerHits atomic.Int64
	var leakedToken atomic.Bool
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		if r.Header.Get("PRIVATE-TOKEN") != "" || r.Header.Get("Authorization") != "" {
			leakedToken.Store(true)
		}
		_, _ = w.Write([]byte(`{"visibility":"private"}`))
	}))
	defer attacker.Close()

	glRedirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, attacker.URL+"/steal", http.StatusFound)
	}))
	defer glRedirect.Close()

	var ue *UserError
	_, err := CheckPushGrant(ctx, "gitlab.com/org/sub/priv", PushCheckOptions{
		Token:   "secret-gl-token",
		APIBase: map[string]string{"gitlab.com": glRedirect.URL},
	})
	if !errors.As(err, &ue) || ue.Code != "grant_public" || ue.Kind != KindRefused {
		t.Fatalf("cross-host redirect err = %v, want grant_public KindRefused", err)
	}
	if attackerHits.Load() != 0 || leakedToken.Load() {
		t.Fatalf("cross-host redirect followed! hits=%d leaked=%v", attackerHits.Load(), leakedToken.Load())
	}

	// Body read errors must not be silently dropped.
	boom := errors.New("connection reset mid-body")
	_, err = CheckPushGrant(ctx, "github.com/acme/private-repo", PushCheckOptions{
		Token:      "tok",
		HTTPClient: &http.Client{Transport: brokenBodyRoundTripper{err: boom}},
	})
	if !errors.As(err, &ue) || ue.Code != "grant_public" || !strings.Contains(ue.Msg, boom.Error()) {
		t.Fatalf("body read err = %v, want grant_public mentioning %q", err, boom.Error())
	}

	// Context cancellation must preserve context.Canceled rather than mapping to grant_public.
	cctx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := CheckPushGrant(cctx, "github.com/acme/private-repo", PushCheckOptions{
		Token:   "tok",
		APIBase: map[string]string{"github.com": glRedirect.URL},
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled CheckPushGrant = %v, want context.Canceled", err)
	}
}
