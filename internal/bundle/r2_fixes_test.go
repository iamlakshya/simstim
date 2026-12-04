package bundle

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/diag"
)

func TestHostFactsNotesBrokenConfigToml(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))

	cfgPath := client.SettingsPath()
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("[[broken toml\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	const prov = "bundle-r2-test-prov"
	tr := &clienttest.Transport{
		Features: []string{"debug"},
		Answers: map[string]any{
			"debug.collect": api.DebugCollected{Home: "/home/dev"},
		},
	}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	client.RegisterProvider(prov, func(client.Host) (client.Lifecycle, error) { return m, nil })
	h := client.Host{Name: "box", Machine: &client.Machine{Provider: prov, ID: "m-1"}}
	conn, err := client.Dial(context.Background(), h, false)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	b := &builder{o: Options{Host: &h}, conn: conn, res: &Result{}}
	if err := b.hostFacts(context.Background()); err != nil {
		t.Fatalf("hostFacts: %v", err)
	}
	joined := strings.Join(b.res.Notes, "\n")
	if !strings.Contains(joined, "config.toml") || !strings.Contains(joined, "secret") {
		t.Fatalf("expected config.toml redaction note, got notes=%v", b.res.Notes)
	}
}

func TestLaptopAndOutsideLimitsAndErrorNotes(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"client-20261016-000001-1.jsonl",
		"client-20261016-000002-2.jsonl",
		"client-20261016-000003-3.jsonl",
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(`{"t":1,"cat":"attach","ev":"key"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// File-count budget stops after maxFiles and records both Left and Notes.
	a, err := newArchive(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b := &builder{a: a, s: NewScrubber(Values{}), res: &Result{}}
	if err := b.laptopDebugFilesWithLimits(context.Background(), dir, 2, 1<<20); err != nil {
		t.Fatal(err)
	}
	a.abort()
	if len(b.res.Left) == 0 || !strings.Contains(strings.Join(b.res.Notes, "\n"), "limit of 2 files") {
		t.Fatalf("file-count limit did not record Left/Notes: left=%+v notes=%v", b.res.Left, b.res.Notes)
	}

	// Byte budget stops immediately once a file exceeds remaining maxBytes,
	// records the size-limit note, and does not read later files.
	a2, err := newArchive(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b2 := &builder{a: a2, s: NewScrubber(Values{}), res: &Result{}}
	if err := b2.laptopDebugFilesWithLimits(context.Background(), dir, 100, 50); err != nil {
		t.Fatal(err)
	}
	if len(a2.files) != 1 {
		a2.abort()
		t.Fatalf("byte limit included %d files (%+v), want 1", len(a2.files), a2.files)
	}
	a2.abort()
	if len(b2.res.Left) != 1 || !strings.Contains(b2.res.Left[0].Why, "size limit") {
		t.Fatalf("byte limit did not stop on first overflow: left=%+v notes=%v", b2.res.Left, b2.res.Notes)
	}
	if !strings.Contains(strings.Join(b2.res.Notes, "\n"), "bundle's size limit") {
		t.Fatalf("byte limit omitted size-limit note: left=%+v notes=%v", b2.res.Left, b2.res.Notes)
	}

	// Oversized outside.txt records an explicit note instead of failing silently.
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, diag.OutsideList), bytes.Repeat([]byte("/tmp/x\n"), (1<<20)/7+10), 0o600); err != nil {
		t.Fatal(err)
	}
	b3 := &builder{s: NewScrubber(Values{}), res: &Result{}}
	if err := b3.outsideFilesWithLimits(context.Background(), outsideDir, 10, 1<<20); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(b3.res.Notes, "\n"), "outside.txt") {
		t.Fatalf("oversized outside.txt produced no note: %v", b3.res.Notes)
	}

	// Unreadable laptop debug directory records a note on non-Windows non-root.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		unreadable := filepath.Join(t.TempDir(), "locked")
		if err := os.Mkdir(unreadable, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unreadable, 0o700) })
		b4 := &builder{s: NewScrubber(Values{}), res: &Result{}}
		if err := b4.laptopDebugFilesWithLimits(context.Background(), unreadable, 10, 1<<20); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(b4.res.Notes, "\n"), "laptop debug folder") {
			t.Fatalf("unreadable laptop debug dir produced no note: %v", b4.res.Notes)
		}
	}
}

func TestScrubberCaseInsensitivePhrasesHostNumberingAndHomeDedup(t *testing.T) {
	s := NewScrubber(Values{
		Homes:    []string{"/home/you", "/home/dev", "/home/you"},
		Hosts:    []string{"Prod+1", "prod+1", "second-box"},
		Sessions: []string{"My App"},
	})

	// Non-adjacent equal-length duplicate homes are deduplicated.
	if len(s.homes) != 2 || len(s.homesEsc) != 2 {
		t.Fatalf("homes not deduplicated: homes=%q len(homesEsc)=%d", s.homes, len(s.homesEsc))
	}

	// Repeated boundary-containing host names reuse <host-1> and never skip <host-2>.
	if got := s.hostPlaceholder("PROD+1"); got != "<host-1>" {
		t.Fatalf("hostPlaceholder(PROD+1) = %q, want <host-1>", got)
	}
	if got := s.hostPlaceholder("second-box"); got != "<host-2>" {
		t.Fatalf("hostPlaceholder(second-box) = %q, want <host-2>", got)
	}

	// Case variants of phrase hosts and sessions are scrubbed and pass Check,
	// including alongside offset-preserving and length-changing Unicode runes.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{
			in:   "connected to PROD+1 for MY APP and prod+1 in my app",
			want: "connected to <host-1> for <session-1> and <host-1> in <session-1>",
		},
		{
			in:   "✓ café PROD+1 and MY APPbar and MY APP.",
			want: "✓ café <host-1> and MY APPbar and <session-1>.",
		},
		{
			in:   "İ PROD+1 and İȺ MY APP",
			want: "İ <host-1> and İȺ <session-1>",
		},
	} {
		out := s.Scrub([]byte(tc.in))
		if string(out) != tc.want {
			t.Fatalf("Scrub(%q) = %q, want %q", tc.in, out, tc.want)
		}
		if leak := s.Check(out); leak != "" {
			t.Fatalf("Check(%q) = %q, want empty", out, leak)
		}
	}

	// replacePhrases allocates one lowercase copy per file, not one per phrase.
	many := make([]string, 40)
	for i := range many {
		many[i] = "proj " + string(rune('a'+i/26)) + string(rune('a'+i%26))
	}
	ms := NewScrubber(Values{Sessions: many})
	buf := bytes.Repeat([]byte("ordinary log line without any matching phrase\n"), 512)
	allocs := testing.AllocsPerRun(5, func() {
		_ = ms.replacePhrases(buf)
	})
	if allocs > 4 {
		t.Fatalf("replacePhrases with %d phrases did %.0f allocs/run, want <= 4", len(many), allocs)
	}
}
