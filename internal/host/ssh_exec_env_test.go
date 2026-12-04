//go:build unix

package host

import (
	"context"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func TestBuildSSHExecCmdPreservesManifestEnvAndOverlaysArgsEnv(t *testing.T) {
	idKey := brand.Env("SESSION")
	m := &Manifest{
		ID:  "abcd2345",
		Cwd: t.TempDir(),
		Env: []string{
			"PATH=/usr/bin:/bin",
			"SESSION_VAR=from-manifest",
			"OVERRIDE_ME=old",
			idKey + "=abcd2345",
		},
	}
	args := api.SSHExecArgs{
		Command: "true",
		Term:    "xterm-256color",
		Env: map[string]string{
			"OVERRIDE_ME":     "new",
			"EXTRA_SECRET":    "tok-123",
			"EMPTY_VAL":       "",
			idKey:             "spoofed",
			"BAD=KEY":         "ignored",
			"BAD_NUL_VAL":     "a\x00b",
			"1BAD_START_NAME": "ignored",
		},
	}
	cmd := buildSSHExecCmd(context.Background(), m, []string{"LOGIN_ONLY=1"}, args)
	got := map[string]string{}
	for _, kv := range cmd.Env {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			got[k] = v
		}
	}
	if got["SESSION_VAR"] != "from-manifest" {
		t.Fatalf("SESSION_VAR = %q, want from-manifest", got["SESSION_VAR"])
	}
	if got["OVERRIDE_ME"] != "new" {
		t.Fatalf("OVERRIDE_ME = %q, want new", got["OVERRIDE_ME"])
	}
	if got["EXTRA_SECRET"] != "tok-123" {
		t.Fatalf("EXTRA_SECRET = %q, want tok-123", got["EXTRA_SECRET"])
	}
	if v, ok := got["EMPTY_VAL"]; !ok || v != "" {
		t.Fatalf("EMPTY_VAL = (%q, %v), want (\"\", true)", v, ok)
	}
	if got[idKey] != "abcd2345" {
		t.Fatalf("%s = %q, want abcd2345 (preserved from manifest, never spoofed)", idKey, got[idKey])
	}
	if got["TERM"] != "xterm-256color" {
		t.Fatalf("TERM = %q, want xterm-256color", got["TERM"])
	}
	for _, forbidden := range []string{"LOGIN_ONLY", "BAD=KEY", "BAD_NUL_VAL", "1BAD_START_NAME"} {
		if _, exists := got[forbidden]; exists {
			t.Fatalf("unexpected env key %q in cmd.Env", forbidden)
		}
	}
}
