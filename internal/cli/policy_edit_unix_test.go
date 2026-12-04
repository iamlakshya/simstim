//go:build unix

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestFindTOMLSectionLineRejectsFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "config.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := findTOMLSectionLine(fifo, "[network]")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "config_unreadable" {
		t.Fatalf("findTOMLSectionLine(FIFO) = %v, want config_unreadable UserError", err)
	}
}

func TestPolicyEditCancelsChildHoldingPipesAndMatchesSingleQuotedTOML(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "st"))
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "sh -c '(sleep 5) & sleep 5'")

	origWait := policyEditWaitDelay
	policyEditWaitDelay = 50 * time.Millisecond
	t.Cleanup(func() { policyEditWaitDelay = origWait })

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	var out, errOut bytes.Buffer
	ios := &IOStreams{In: bytes.NewReader(nil), Out: &out, ErrOut: &errOut}
	cmd := RootWithIO(ios)
	cmd.SetArgs([]string{"policy", "edit", "--all"})
	start := time.Now()
	err := cmd.ExecuteContext(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("policy edit cancelled err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("policy edit hung for %s with child holding output pipes", elapsed)
	}

	// Single-quoted go-toml/v2 host and repo headers are located properly.
	hostsFile := filepath.Join(home, "hosts.toml")
	if err := os.WriteFile(hostsFile, []byte("[[hosts]]\nname = 'my-vps'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if line, err := findTOMLSectionLine(hostsFile, tomlHostNameNeedles("my-vps")...); err != nil || line != 2 {
		t.Fatalf("findTOMLSectionLine(single-quoted host) = (%d, %v), want (2, nil)", line, err)
	}
	cfgFile := filepath.Join(home, "config.toml")
	if err := os.WriteFile(cfgFile, []byte("[network]\n\n[repos.'github.com/acme/api']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if line, err := findTOMLSectionLine(cfgFile, tomlSectionNeedles("repos", "github.com/acme/api")...); err != nil || line != 3 {
		t.Fatalf("findTOMLSectionLine(single-quoted repo) = (%d, %v), want (3, nil)", line, err)
	}
}
