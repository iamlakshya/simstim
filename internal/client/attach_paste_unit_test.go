package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/keys"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/term"
)

// fakeUploadConn serves Upload requests over an in-memory pipe, answering each
// upload with remotePath, and records all subsequent TInput frames.
func fakeUploadConn(t *testing.T, remotePath string) (*Conn, <-chan []byte) {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	t.Cleanup(func() {
		_ = c2sR.Close()
		_ = s2cW.Close()
	})
	c := &Conn{
		Host:    Host{Name: "box"},
		w:       proto.NewWriter(c2sW),
		stdin:   c2sW,
		pending: map[uint64]chan proto.Response{},
		stream:  make(chan proto.Frame, 4),
		done:    make(chan struct{}),
	}
	inputs := make(chan []byte, 4)
	go func() {
		defer s2cW.Close()
		br := bufio.NewReader(c2sR)
		bw := proto.NewWriter(s2cW)
		for {
			f, err := proto.Read(br)
			if err != nil {
				return
			}
			switch f.Type {
			case proto.TUploadEnd:
				var end proto.UploadEnd
				if err := json.Unmarshal(f.Payload, &end); err != nil {
					return
				}
				res, _ := json.Marshal(proto.UploadResult{Path: remotePath})
				_ = bw.WriteJSON(proto.TResponse, proto.Response{ID: end.ID, OK: true, Result: res})
			case proto.TInput:
				inputs <- append([]byte(nil), f.Payload...)
			default:
			}
		}
	}()
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.readLoop(bufio.NewReader(s2cR))
	}()
	t.Cleanup(c.Close)
	return c, inputs
}

func TestUploadAndDropPasteQuoteAndSanitizeRemotePath(t *testing.T) {
	// Include spaces, shell operators (;, &, (, )), newline, and a bracketed-paste
	// terminator escape sequence to ensure ShellWord quotes and strips ESC.
	hostilePath := "/tmp/dir with space/a;b&(c)\n\x1b[201~touch pwned.png"
	wantWord := ShellWord(hostilePath)
	if strings.ContainsAny(wantWord, "\x1b\n") {
		t.Fatalf("ShellWord(%q) = %q, still contains control bytes", hostilePath, wantWord)
	}
	if !strings.HasPrefix(wantWord, "'") || !strings.HasSuffix(wantWord, "'") {
		t.Fatalf("ShellWord(%q) = %q, want single-quoted shell word", hostilePath, wantWord)
	}

	t.Run("sendUpload", func(t *testing.T) {
		c, inputs := fakeUploadConn(t, hostilePath)
		outFile, err := os.CreateTemp(t.TempDir(), "out")
		if err != nil {
			t.Fatal(err)
		}
		defer outFile.Close()
		tr := term.NewTracker()
		tr.M.Private[2004] = true
		a := &attacher{
			conn:    c,
			o:       AttachOptions{Session: "sess1", Out: outFile},
			tracker: tr,
		}
		if err := a.sendUpload(context.Background(), "clip.png", []byte("\x89PNG\r\n\x1a\ndata")); err != nil {
			t.Fatal(err)
		}
		got := string(<-inputs)
		want := "\x1b[200~" + wantWord + " \x1b[201~"
		if got != want {
			t.Fatalf("sendUpload sent %q, want %q", got, want)
		}
		// Exactly one closing bracketed paste sequence at the very end.
		if strings.Count(got, "\x1b[201~") != 1 {
			t.Fatalf("sendUpload payload %q broke out of bracketed paste", got)
		}
	})

	t.Run("droppedFilePaste", func(t *testing.T) {
		c, inputs := fakeUploadConn(t, hostilePath)
		dir := t.TempDir()
		localFile := filepath.Join(dir, "shot.png")
		if err := os.WriteFile(localFile, []byte("\x89PNG\r\n\x1a\npayload"), 0o600); err != nil {
			t.Fatal(err)
		}
		outFile, err := os.CreateTemp(dir, "out")
		if err != nil {
			t.Fatal(err)
		}
		defer outFile.Close()
		clipFile := filepath.Join(dir, "paste-guard.json")
		tr := term.NewTracker()
		tr.M.Private[2004] = true
		a := &attacher{
			conn:    c,
			o:       AttachOptions{Session: "sess1", Out: outFile, Settings: DefaultSettings()},
			tracker: tr,
			guard:   newPasteGuard(newClipMemory(clipFile, time.Now)),
		}
		// Prevent test from touching the host clipboard.
		st := NewStore(Roots{
			LookupEnv: func(k string) (string, bool) {
				if strings.HasSuffix(k, "_TEST_CLIPBOARD_TEXT") {
					return "", true
				}
				return "", false
			},
		})
		ctx := WithStore(context.Background(), st)
		if err := a.paste(ctx, keys.Piece{
			Text: []byte(localFile),
			Raw:  []byte("\x1b[200~" + localFile + "\x1b[201~"),
		}); err != nil {
			t.Fatal(err)
		}
		got := string(<-inputs)
		want := "\x1b[200~" + wantWord + " \x1b[201~"
		if got != want {
			t.Fatalf("paste sent %q, want %q", got, want)
		}
		if strings.Count(got, "\x1b[201~") != 1 {
			t.Fatalf("paste payload %q broke out of bracketed paste", got)
		}
	})

	t.Run("oversizedDroppedFileEmitsNotice", func(t *testing.T) {
		c, inputs := fakeUploadConn(t, hostilePath)
		dir := t.TempDir()
		bigFile := filepath.Join(dir, "huge.png")
		f, err := os.OpenFile(bigFile, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(MaxImage + 1); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		outFile, err := os.CreateTemp(dir, "out")
		if err != nil {
			t.Fatal(err)
		}
		defer outFile.Close()
		a := &attacher{
			conn:    c,
			o:       AttachOptions{Host: Host{Name: "box"}, Session: "sess1", Out: outFile, Settings: DefaultSettings()},
			tracker: term.NewTracker(),
			guard:   newPasteGuard(newClipMemory(filepath.Join(dir, "paste-guard.json"), time.Now)),
		}
		st := NewStore(Roots{
			LookupEnv: func(k string) (string, bool) {
				if strings.HasSuffix(k, "_TEST_CLIPBOARD_TEXT") {
					return "", true
				}
				return "", false
			},
		})
		raw := []byte("\x1b[200~" + bigFile + "\x1b[201~")
		if err := a.paste(WithStore(context.Background(), st), keys.Piece{Text: []byte(bigFile), Raw: raw}); err != nil {
			t.Fatal(err)
		}
		if got := string(<-inputs); got != string(raw) {
			t.Fatalf("oversized drop forwarded %q, want raw %q", got, raw)
		}
		noticeBytes, err := os.ReadFile(outFile.Name())
		if err != nil {
			t.Fatal(err)
		}
		notice := string(noticeBytes)
		for _, want := range []string{"did not upload", "huge.png", "is larger than 16 MiB", "The paste went in as text.", "Try:"} {
			if !strings.Contains(notice, want) {
				t.Fatalf("oversized drop notice %q missing %q", notice, want)
			}
		}
	})

	t.Run("droppedFileReadErrorEmitsNotice", func(t *testing.T) {
		c, inputs := fakeUploadConn(t, hostilePath)
		dir := t.TempDir()
		okFile := filepath.Join(dir, "ok.png")
		badFile := filepath.Join(dir, "broken.png")
		for _, p := range []string{okFile, badFile} {
			if err := os.WriteFile(p, []byte("\x89PNG\r\n\x1a\ndata"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		origRead := attachReadDropped
		attachReadDropped = func(f *os.File, limit int) ([]byte, bool, error) {
			if filepath.Base(f.Name()) == "broken.png" {
				return nil, false, errors.New("i/o error")
			}
			return origRead(f, limit)
		}
		t.Cleanup(func() { attachReadDropped = origRead })

		outFile, err := os.CreateTemp(dir, "out")
		if err != nil {
			t.Fatal(err)
		}
		defer outFile.Close()
		a := &attacher{
			conn:    c,
			o:       AttachOptions{Host: Host{Name: "box"}, Session: "sess1", Out: outFile, Settings: DefaultSettings()},
			tracker: term.NewTracker(),
			guard:   newPasteGuard(newClipMemory(filepath.Join(dir, "paste-guard.json"), time.Now)),
		}
		st := NewStore(Roots{
			LookupEnv: func(k string) (string, bool) {
				if strings.HasSuffix(k, "_TEST_CLIPBOARD_TEXT") {
					return "", true
				}
				return "", false
			},
		})
		joined := okFile + " " + badFile
		raw := []byte("\x1b[200~" + joined + "\x1b[201~")
		if err := a.paste(WithStore(context.Background(), st), keys.Piece{Text: []byte(joined), Raw: raw}); err != nil {
			t.Fatal(err)
		}
		if got := string(<-inputs); got != string(raw) {
			t.Fatalf("failed read drop forwarded %q, want raw %q", got, raw)
		}
		noticeBytes, err := os.ReadFile(outFile.Name())
		if err != nil {
			t.Fatal(err)
		}
		notice := string(noticeBytes)
		for _, want := range []string{"did not upload 2 files", "broken.png", "could not be read (i/o error)", "The paste went in as text.", "Try:"} {
			if !strings.Contains(notice, want) {
				t.Fatalf("read error drop notice %q missing %q", notice, want)
			}
		}
	})

	t.Run("linuxMissingClipboardToolKeepsPathPasteAsText", func(t *testing.T) {
		origRun, origGOOS := clipRunTool, clipGOOS
		t.Cleanup(func() { clipRunTool, clipGOOS = origRun, origGOOS })
		clipGOOS = func() string { return "linux" }

		dir := t.TempDir()
		localFile := filepath.Join(dir, "shot.png")
		if err := os.WriteFile(localFile, []byte("\x89PNG\r\n\x1a\ndata"), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name     string
			env      map[string]string
			wantHint string
		}{
			{"wayland", map[string]string{"WAYLAND_DISPLAY": "wayland-0"}, "Try: install wl-clipboard (wl-paste)"},
			{"x11", map[string]string{"DISPLAY": ":0"}, "Try: install xclip or xsel"},
			{"headless", nil, "Try: install wl-clipboard (Wayland) or xclip (X11)"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clipRunTool = func(context.Context, int, []string) boundedToolResult { return boundedToolResult{} }
				c, inputs := fakeUploadConn(t, hostilePath)
				outFile, err := os.CreateTemp(dir, "out-"+tc.name)
				if err != nil {
					t.Fatal(err)
				}
				defer outFile.Close()
				a := &attacher{
					conn:    c,
					o:       AttachOptions{Host: Host{Name: "box"}, Session: "sess1", Out: outFile, Settings: DefaultSettings()},
					tracker: term.NewTracker(),
					guard:   newPasteGuard(newClipMemory(filepath.Join(dir, "pg-"+tc.name+".json"), time.Now)),
				}
				st := NewStore(Roots{
					LookupEnv: func(k string) (string, bool) {
						v, ok := tc.env[k]
						return v, ok
					},
				})
				raw := []byte("\x1b[200~" + localFile + "\x1b[201~")
				if err := a.paste(WithStore(context.Background(), st), keys.Piece{Text: []byte(localFile), Raw: raw}); err != nil {
					t.Fatal(err)
				}
				if got := string(<-inputs); got != string(raw) {
					t.Fatalf("missing-tool paste forwarded %q, want raw %q", got, raw)
				}
				noticeBytes, err := os.ReadFile(outFile.Name())
				if err != nil {
					t.Fatal(err)
				}
				notice := string(noticeBytes)
				for _, want := range []string{"did not upload", "shot.png", "no clipboard tool is installed", "The paste went in as text.", tc.wantHint} {
					if !strings.Contains(notice, want) {
						t.Fatalf("missing-tool notice %q missing %q", notice, want)
					}
				}
			})
		}

		// When a Linux clipboard tool IS present and runs (for example returning
		// empty/non-text clipboard), a drag still uploads normally.
		clipRunTool = func(context.Context, int, []string) boundedToolResult { return boundedToolResult{ran: true} }
		c, inputs := fakeUploadConn(t, hostilePath)
		outFile, err := os.CreateTemp(dir, "out-ran")
		if err != nil {
			t.Fatal(err)
		}
		defer outFile.Close()
		tr := term.NewTracker()
		tr.M.Private[2004] = true
		a := &attacher{
			conn:    c,
			o:       AttachOptions{Host: Host{Name: "box"}, Session: "sess1", Out: outFile, Settings: DefaultSettings()},
			tracker: tr,
			guard:   newPasteGuard(newClipMemory(filepath.Join(dir, "pg-ran.json"), time.Now)),
		}
		st := NewStore(Roots{
			LookupEnv: func(k string) (string, bool) {
				if k == "DISPLAY" {
					return ":0", true
				}
				return "", false
			},
		})
		if err := a.paste(WithStore(context.Background(), st), keys.Piece{
			Text: []byte(localFile),
			Raw:  []byte("\x1b[200~" + localFile + "\x1b[201~"),
		}); err != nil {
			t.Fatal(err)
		}
		want := "\x1b[200~" + wantWord + " \x1b[201~"
		if got := string(<-inputs); got != want {
			t.Fatalf("drag with present clipboard tool sent %q, want %q", got, want)
		}
	})

	t.Run("linuxMissingClipboardImageToolWarnsOnce", func(t *testing.T) {
		origRun, origGOOS := clipRunTool, clipGOOS
		t.Cleanup(func() { clipRunTool, clipGOOS = origRun, origGOOS })
		clipGOOS = func() string { return "linux" }
		clipRunTool = func(context.Context, int, []string) boundedToolResult { return boundedToolResult{} }

		dir := t.TempDir()
		outFile, err := os.CreateTemp(dir, "out-img")
		if err != nil {
			t.Fatal(err)
		}
		defer outFile.Close()
		c, inputs := fakeUploadConn(t, hostilePath)
		a := &attacher{
			conn:    c,
			o:       AttachOptions{Host: Host{Name: "box"}, Session: "sess1", Out: outFile, Settings: DefaultSettings()},
			tracker: term.NewTracker(),
			swallow: map[int]bool{},
		}
		stDisplay := NewStore(Roots{
			LookupEnv: func(k string) (string, bool) {
				if k == "DISPLAY" {
					return ":0", true
				}
				return "", false
			},
		})
		ctxDisplay := WithStore(context.Background(), stDisplay)
		for range 2 {
			if err := a.imageKey(ctxDisplay, keys.Piece{Raw: []byte{0x16}}); err != nil {
				t.Fatal(err)
			}
			if got := string(<-inputs); got != "\x16" {
				t.Fatalf("imageKey forwarded %q, want Ctrl+V", got)
			}
		}
		noticeBytes, err := os.ReadFile(outFile.Name())
		if err != nil {
			t.Fatal(err)
		}
		notice := string(noticeBytes)
		if count := strings.Count(notice, "Try: install xclip."); count != 1 {
			t.Fatalf("missing image tool notice count = %d in %q, want 1", count, notice)
		}

		// Headless Linux (no WAYLAND_DISPLAY or DISPLAY) stays quiet on Ctrl+V.
		outHeadless, err := os.CreateTemp(dir, "out-headless")
		if err != nil {
			t.Fatal(err)
		}
		defer outHeadless.Close()
		aHeadless := &attacher{
			conn:    c,
			o:       AttachOptions{Host: Host{Name: "box"}, Session: "sess1", Out: outHeadless, Settings: DefaultSettings()},
			tracker: term.NewTracker(),
			swallow: map[int]bool{},
		}
		stHeadless := NewStore(Roots{LookupEnv: func(string) (string, bool) { return "", false }})
		if err := aHeadless.imageKey(WithStore(context.Background(), stHeadless), keys.Piece{Raw: []byte{0x16}}); err != nil {
			t.Fatal(err)
		}
		if got := string(<-inputs); got != "\x16" {
			t.Fatalf("headless imageKey forwarded %q, want Ctrl+V", got)
		}
		if b, err := os.ReadFile(outHeadless.Name()); err != nil || len(b) != 0 {
			t.Fatalf("headless imageKey wrote notice %q (err=%v), want none", b, err)
		}
	})
}

func TestSplitDroppedPathsWindows(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		windows bool
		want    []string
	}{
		{
			name:    "windows_unquoted_single",
			in:      `C:\Work\dev\shot.png`,
			windows: true,
			want:    []string{`C:\Work\dev\shot.png`},
		},
		{
			name:    "windows_quoted_with_spaces_and_second_file",
			in:      `"C:\Work\my docs\shot.png" C:\Temp\other.png`,
			windows: true,
			want:    []string{`C:\Work\my docs\shot.png`, `C:\Temp\other.png`},
		},
		{
			name:    "windows_single_quoted_unc",
			in:      `'\\server\share\dir with space\pic.png'`,
			windows: true,
			want:    []string{`\\server\share\dir with space\pic.png`},
		},
		{
			name:    "windows_unclosed_quote",
			in:      `"C:\Work\dev\shot.png`,
			windows: true,
			want:    nil,
		},
		{
			name:    "unix_backslash_space_escape",
			in:      `/tmp/my\ dir/shot.png`,
			windows: false,
			want:    []string{`/tmp/my dir/shot.png`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := splitDroppedPaths(tc.in, tc.windows)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("splitDroppedPaths(%q, windows=%v) = %q, want %q", tc.in, tc.windows, got, tc.want)
			}
		})
	}
}
