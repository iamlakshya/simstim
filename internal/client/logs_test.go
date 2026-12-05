package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestHostRedactionSecretNamesMatchesPerSessionProvider(t *testing.T) {
	s := Settings{
		Secrets: map[string]any{
			"PROVIDER_TOK": map[string]any{
				"run":      "echo prov",
				"on_hosts": []any{"e2b"},
			},
			"HOST_TOK": map[string]any{
				"run":      "echo host",
				"on_hosts": []any{"box"},
			},
			"GLOBAL_TOK": "echo global",
		},
	}

	e2bHost := Host{
		Name:    "e2b-sess1",
		Machine: &Machine{Provider: "e2b", Session: "abcd1234"},
	}
	gotE2B := hostRedactionSecretNames(s, e2bHost, nil)
	wantE2B := []string{"PROVIDER_TOK"}
	if !slices.Equal(gotE2B, wantE2B) {
		t.Fatalf("hostRedactionSecretNames(e2b) = %v, want %v", gotE2B, wantE2B)
	}

	regularHost := Host{Name: "box"}
	gotBox := hostRedactionSecretNames(s, regularHost, nil)
	wantBox := []string{"GLOBAL_TOK", "HOST_TOK"}
	if !slices.Equal(gotBox, wantBox) {
		t.Fatalf("hostRedactionSecretNames(box) = %v, want %v", gotBox, wantBox)
	}
}

func TestNewHostLogRedactorStrictReportsUnresolvedSecretsAndPreservesCancel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell secret command test")
	}
	cfgDir := t.TempDir()
	const cfgTOML = "[secrets]\nGOOD_SECRET = \"printf '%s' 'opaque-good-val-99'\"\nBROKEN_SECRET = \"sh -c 'exit 1'\"\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	st := NewStore(Roots{ConfigDir: cfgDir, CacheDir: t.TempDir(), StateDir: t.TempDir()})
	ctx := WithStore(context.Background(), st)

	redactor, err := NewHostLogRedactorStrict(ctx, Host{Name: "box"}, []string{"GOOD_SECRET", "BROKEN_SECRET"})
	if err != nil {
		t.Fatalf("NewHostLogRedactorStrict: %v", err)
	}
	defer redactor.Clear()

	// Good secret is still redacted (best-effort coverage preserved).
	got := redactor.RedactEntry(api.SessionLogEntry{Message: "tok=opaque-good-val-99"})
	if strings.Contains(got.Message, "opaque-good-val-99") {
		t.Fatalf("resolved secret was not redacted: %q", got.Message)
	}
	// Broken secret is surfaced via structured Warnings().
	warns := redactor.Warnings()
	if len(warns) != 1 || warns[0].Name != "BROKEN_SECRET" {
		t.Fatalf("Warnings = %+v, want [BROKEN_SECRET]", warns)
	}
	summary := FormatUnresolvedSecretWarning(warns)
	if !strings.Contains(summary, "BROKEN_SECRET") || strings.Contains(summary, "opaque-good-val-99") {
		t.Fatalf("FormatUnresolvedSecretWarning = %q", summary)
	}

	// Cancelled parent context must return context.Canceled instead of silently partial redactor.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := NewHostLogRedactorStrict(cctx, Host{Name: "box"}, []string{"GOOD_SECRET"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("NewHostLogRedactorStrict(canceled) = %v, want context.Canceled", err)
	}
}
