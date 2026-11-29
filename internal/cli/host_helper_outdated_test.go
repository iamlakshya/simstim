package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestHostShowAndNewAutoDryRunDistinguishMissingAndOutdatedHelper(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("POSIX shell host helper check runs on Unix")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("NO_COLOR", "1")

	ctx := context.Background()
	emptyHome := t.TempDir()
	outdatedHome := t.TempDir()
	const oldVer = "0.1.2-oldhash"
	oldDir := filepath.Join(outdatedHome, ".local", "share", brand.Name, "bin", oldVer)
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldBin := filepath.Join(oldDir, brand.HostBinary)
	if err := os.WriteFile(oldBin, []byte("#!/bin/sh\necho SHOULD_NOT_RUN >&2; exit 99\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(oldVer, filepath.Join(outdatedHome, ".local", "share", brand.Name, "bin", "current")); err != nil {
		t.Fatal(err)
	}

	client.RegisterProvider("emptysh-t0380", func(client.Host) (client.Lifecycle, error) {
		return &localShellLifecycle{home: emptyHome}, nil
	})
	client.RegisterProvider("oldsh-t0380", func(client.Host) (client.Lifecycle, error) {
		return &localShellLifecycle{home: outdatedHome}, nil
	})

	if err := saveHost(ctx, client.Host{
		Name:    "nohelper",
		Machine: &client.Machine{Provider: "emptysh-t0380", ID: "empty-1"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := saveHost(ctx, client.Host{
		Name:    "ha",
		Machine: &client.Machine{Provider: "oldsh-t0380", ID: "old-1"},
	}); err != nil {
		t.Fatal(err)
	}

	wanted := client.HelperVersion()

	// 1. host show on a host with NO helper reports "did not answer: ... not installed".
	showOut, showHints, err := runApart(t, "host", "show", "nohelper")
	if err != nil {
		t.Fatalf("host show nohelper: %v", err)
	}
	if !strings.Contains(showOut, "nohelper did not answer: the "+brand.Name+" helper is not installed on nohelper") ||
		!strings.Contains(showHints, "Try: "+brand.Name+" host upgrade nohelper") {
		t.Fatalf("host show nohelper:\nstdout:\n%s\nstderr:\n%s", showOut, showHints)
	}

	// 2. host show on a host with an OLDER helper shows installed & wanted versions
	// instead of "did not answer", and never installs anything.
	outShow, outHints, err := runApart(t, "host", "show", "ha")
	if err != nil {
		t.Fatalf("host show ha: %v", err)
	}
	wantHelperLine := "Helper      " + brand.HostBinary + " " + oldVer + " (this client needs " + wanted + ")"
	if !strings.Contains(outShow, wantHelperLine) ||
		strings.Contains(outShow, "did not answer") ||
		!strings.Contains(outHints, "Try: "+brand.Name+" host upgrade ha") {
		t.Fatalf("host show ha:\nstdout:\n%s\nstderr:\n%s", outShow, outHints)
	}

	// 3. host show --json validates against host_show schema and includes both versions.
	outJSON := okJSON(t, "host", "show", "ha", "--json")
	if err := schema.Validate("host_show", []byte(outJSON)); err != nil {
		t.Fatalf("host show ha --json failed schema: %v\n%s", err, outJSON)
	}
	var parsedShow schema.HostShow
	if err := json.Unmarshal([]byte(outJSON), &parsedShow); err != nil {
		t.Fatal(err)
	}
	wantErr := "ha has helper " + oldVer + ", and this client needs " + wanted
	if parsedShow.Reachable || parsedShow.Error != wantErr || parsedShow.Try != brand.Name+" host upgrade ha" {
		t.Fatalf("host show ha --json = %+v, want error=%q try=%q", parsedShow, wantErr, brand.Name+" host upgrade ha")
	}

	// 4. new auto --dry-run (text & --json) lists both hosts as skipped with distinct reasons.
	dryOut, dryErr, err := runApart(t, "new", "auto", "--dry-run")
	if err != nil || dryErr != "" {
		t.Fatalf("new auto --dry-run: err=%v stderr=%q\nstdout:\n%s", err, dryErr, dryOut)
	}
	for _, want := range []string{
		"nohelper", "helper not installed",
		"ha", "helper out of date (host upgrade ha)",
	} {
		if !strings.Contains(dryOut, want) {
			t.Errorf("new auto --dry-run lacks %q:\n%s", want, dryOut)
		}
	}

	dryJSON := okJSON(t, "new", "auto", "--dry-run", "--json")
	if err := schema.Validate("place_dry_run", []byte(dryJSON)); err != nil {
		t.Fatalf("new auto --dry-run --json failed schema: %v\n%s", err, dryJSON)
	}
	var parsedDry schema.PlaceDryRun
	if err := json.Unmarshal([]byte(dryJSON), &parsedDry); err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, c := range parsedDry.Candidates {
		if c.Verdict != "skipped" {
			t.Errorf("candidate %s verdict = %q, want skipped", c.Host, c.Verdict)
		}
		reasons[c.Host] = c.Reason
	}
	if reasons["nohelper"] != "helper not installed" || reasons["ha"] != "helper out of date (host upgrade ha)" {
		t.Fatalf("dry-run JSON reasons = %+v", reasons)
	}

	// 5. Neither host show nor new auto --dry-run installed the new helper.
	if _, statErr := os.Stat(filepath.Join(emptyHome, ".local", "share", brand.Name)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("emptyHome modified: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(outdatedHome, ".local", "share", brand.Name, "bin", wanted)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("outdatedHome installed wanted version: %v", statErr)
	}
}
