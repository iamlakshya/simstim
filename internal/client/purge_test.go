package client_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestAgentLoginAllowlistProbeAndDelete(t *testing.T) {
	if _, err := client.ValidateAgentLoginFiles([]string{"~/.ssh/id_ed25519"}); err == nil {
		t.Fatal("ValidateAgentLoginFiles accepted arbitrary ~/.ssh key")
	}
	if _, err := client.ValidateAgentLoginFiles([]string{"~/.claude/../../etc/passwd"}); err == nil {
		t.Fatal("ValidateAgentLoginFiles accepted traversal path")
	}

	home := t.TempDir()
	cred := filepath.Join(home, ".claude", ".credentials.json")
	keep := filepath.Join(home, ".ssh", "authorized_keys")
	for _, p := range []string{cred, keep} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tr := &homeShellTransport{home: home}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	found, err := client.ProbeAgentLoginFiles(ctx, tr)
	if err != nil {
		t.Fatalf("ProbeAgentLoginFiles: %v", err)
	}
	if !slices.Equal(found, []string{"~/.claude/.credentials.json"}) {
		t.Fatalf("ProbeAgentLoginFiles = %v, want [~/.claude/.credentials.json]", found)
	}
	if err := client.DeleteAgentLoginFiles(ctx, tr, found); err != nil {
		t.Fatalf("DeleteAgentLoginFiles: %v", err)
	}
	if _, err := os.Stat(cred); !os.IsNotExist(err) {
		t.Errorf("login file still exists after delete: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("authorized_keys was affected: %v", err)
	}
}

func TestRootStepRecordUndoAndQuoting(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	rec := client.RootStepRecord{
		Host:       "box",
		User:       "dev",
		Steps:      []string{"kvm-acl", "kvm-group"},
		UndoScript: "#!/bin/sh\nset -e\ngpasswd -d dev kvm\n",
	}
	if err := client.SaveRootSteps(rec); err != nil {
		t.Fatalf("SaveRootSteps: %v", err)
	}
	loaded, ok, err := client.LoadRootSteps("box")
	if err != nil || !ok || !slices.Equal(loaded.Steps, rec.Steps) {
		t.Fatalf("LoadRootSteps = %+v, ok=%v, err=%v", loaded, ok, err)
	}

	script := client.RootUndoScript(loaded)
	dir := t.TempDir()
	path, sha, err := client.WriteRootUndoScript(dir, "box", script)
	if err != nil {
		t.Fatalf("WriteRootUndoScript: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("undo script mode = %o, want 0600", fi.Mode().Perm())
	}
	if sha != client.ScriptSHA256(script) || len(sha) != 64 {
		t.Errorf("unexpected sha256 %q", sha)
	}

	// SingleQuotePOSIX must round-trip tricky characters through /bin/sh.
	quoted := client.SingleQuotePOSIX("echo 'hi' && printf '$(id)'")
	if !strings.HasPrefix(quoted, "'") || !strings.HasSuffix(quoted, "'") || !strings.Contains(quoted, `'\''`) {
		t.Errorf("SingleQuotePOSIX = %q", quoted)
	}

	if err := client.DeleteRootSteps("box"); err != nil {
		t.Fatalf("DeleteRootSteps: %v", err)
	}
	if _, ok, err := client.LoadRootSteps("box"); err != nil || ok {
		t.Fatalf("after delete = ok:%v err:%v", ok, err)
	}
}
