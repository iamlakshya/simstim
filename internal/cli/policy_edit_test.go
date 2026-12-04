package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestPolicyEditAtomicEnsureBoundedReadQuotedProfileAndCancel(t *testing.T) {
	isoRoot := t.TempDir()
	st := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(isoRoot, "config"),
		CacheDir:   filepath.Join(isoRoot, "cache"),
		StateDir:   filepath.Join(isoRoot, "state"),
		HomeDir:    filepath.Join(isoRoot, "home"),
		RuntimeDir: filepath.Join(isoRoot, "run"),
	})
	ctx := client.WithStore(context.Background(), st)

	// 1. EnsureEditableFile creates missing file and never truncates an existing file.
	cfgPath := st.SettingsPath()
	if err := st.EnsureEditableFile(ctx, cfgPath); err != nil {
		t.Fatalf("EnsureEditableFile create: %v", err)
	}
	wantContent := "[network]\nallow = [\"api.example.com\"]\n"
	if err := os.WriteFile(cfgPath, []byte(wantContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureEditableFile(ctx, cfgPath); err != nil {
		t.Fatalf("EnsureEditableFile existing: %v", err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil || string(got) != wantContent {
		t.Fatalf("EnsureEditableFile altered existing file: got=%q err=%v", string(got), err)
	}

	// 2. Quoted profile tables such as [profiles."a.b"] and [profiles."a.b".network] match.
	quotedTOML := strings.Join([]string{
		"[network]",
		"unknown = \"ask\"",
		"[profiles.\"a.b\".network]",
		"allow = [\"api.example.com\"]",
		"[profiles.\"dev-staging\"]",
		"[profiles.\"dev\"]",
	}, "\n") + "\n"
	if err := os.WriteFile(cfgPath, []byte(quotedTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	path, needles, err := resolveEditTarget(ctx, st, "", "", "a.b", false)
	if err != nil || path != cfgPath {
		t.Fatalf("resolveEditTarget(a.b) = (%q, %v, %v)", path, needles, err)
	}
	line, err := findTOMLSectionLine(path, needles...)
	if err != nil || line != 3 {
		t.Fatalf("findTOMLSectionLine(a.b) = (%d, %v), want (3, nil)", line, err)
	}
	_, devNeedles, err := resolveEditTarget(ctx, st, "", "", "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	line, err = findTOMLSectionLine(path, devNeedles...)
	if err != nil || line != 6 {
		t.Fatalf("findTOMLSectionLine(dev quoted) = (%d, %v), want (6, nil)", line, err)
	}

	// 3. Oversized config (> MaxConfigBytes) returns config_too_large instead of unbounded ReadFile.
	big := bytes.Repeat([]byte("# comment\n"), 120_000)
	if err := os.WriteFile(cfgPath, big, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = findTOMLSectionLine(cfgPath, "[network]")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "config_too_large" {
		t.Fatalf("findTOMLSectionLine(>1MiB) = %v, want config_too_large UserError", err)
	}

	// 4. Context cancellation while editor runs returns context.Canceled (not editor_failed).
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.WriteFile(cfgPath, []byte(wantContent), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "sh -c 'exec sleep 10'")
	a := newApp(engine.Deps{Store: st}, localSessionHooks{})
	cctx, cancel := context.WithTimeout(withApp(ctx, a), 120*time.Millisecond)
	defer cancel()
	cmd := &cobra.Command{Use: "edit"}
	attachIO(cmd, &IOStreams{In: strings.NewReader(""), Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}})
	cmd.SetContext(cctx)
	err = runPolicyEdit(cmd, "", "", "", true)
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled runPolicyEdit = %T (%v), want context error instead of editor_failed", err, err)
	}
}
