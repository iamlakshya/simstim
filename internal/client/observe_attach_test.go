//go:build !windows

package client_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
)

// TestAttachObservesOutputWithoutChangingBytes proves that the P7.3 terminal
// output observer counts all six risky sequence classes during a real attach
// while leaving every single session byte unchanged (byte-exact G8).
func TestAttachObservesOutputWithoutChangingBytes(t *testing.T) {
	r := newAttachRun(t)
	spoofTitle := brand.DisplayName + " · box"
	payload := append(clienttest.EveryByte(2048), []byte(
		"\x1b]52;c;b25l\x07"+
			"\x1b]52;c;dHdv\x1b\\"+
			"\x1b]52;p;dGhyZWU=\x07"+
			"\x1b]52;c;?\x07"+ // query: must not count
			"\x1b]777;notify;"+spoofTitle+";fake prompt\x1b\\"+
			"\x1b]777;notify;Agent;normal notice\x1b\\"+
			"\x1b[20t\x1b[21t"+
			"\x1bP$qm\x1b\\"+
			"\x1b]1337;File=inline=1:QUJD\x07"+
			"\x1b]5113;ac=send;id=k1;n=Zm9v;sz=3;d=AQID\x1b\\"+
			"\x1b]5113;ac=data;id=k1;d=AQID\x1b\\"+
			" OBS-END",
	)...)
	file := filepath.Join(r.h.Home, "observed.bin")
	if err := os.WriteFile(file, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	id := r.session(fmt.Sprintf("stty raw -echo; head -c 1 >/dev/null; cat %s; exec sleep 60", file))
	done := r.attach(context.Background(), id, client.DefaultSettings())
	r.term.WaitFor(rawReady)
	r.term.Type("x")
	out := r.term.WaitFor(" OBS-END")
	if !bytes.Contains(out, payload) {
		t.Fatal("observed session bytes were modified on the way to the terminal")
	}

	r.term.Type(detach)
	e := r.end(done)
	if e.err != nil || !e.res.Detached {
		t.Fatalf("attach end = %+v, %v", e.res, e.err)
	}
	want := client.TerminalObserved{
		OSC52Writes:          3,
		SpoofedNotifications: 1,
		TitleReports:         2,
		DECRQSSReports:       1,
		OSC1337Files:         1,
		KittyFileTransfers:   1,
	}
	if e.res.Observed != want {
		t.Fatalf("Observed = %+v, want %+v", e.res.Observed, want)
	}
	notice := e.res.Observed.DetachNotice("auth-fix")
	for _, sub := range []string{
		"auth-fix wrote to your clipboard 3 times",
		"sent 1 notification copying " + brand.DisplayName + "'s title",
		"requested 2 title reports",
		"requested 1 DECRQSS report",
		"sent 1 OSC 1337 file transfer",
		"started 1 kitty file transfer",
	} {
		if !strings.Contains(notice, sub) {
			t.Errorf("DetachNotice = %q, missing %q", notice, sub)
		}
	}
}

// TestAttachInteractiveWarnsOnKnownBadXTVersionAndStaysByteExact proves that an
// interactive attach queries XTVERSION, warns when the terminal matches a
// laptop_terminal advisory, stays quiet on a fixed version, and still passes
// every session byte through unchanged.
func TestAttachInteractiveWarnsOnKnownBadXTVersionAndStaysByteExact(t *testing.T) {
	runCase := func(t *testing.T, xtReply string, wantWarn bool) {
		t.Helper()
		r := newAttachRun(t)
		payload := []byte("\x1b]52;c;aGVsbG8=\x07 XT-OK")
		file := filepath.Join(r.h.Home, "xt.bin")
		if err := os.WriteFile(file, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		id := r.session(fmt.Sprintf("stty raw -echo; head -c 1 >/dev/null; cat %s; exec sleep 60", file))

		// Answer XTVERSION + DA1 promptly when Attach sends "\x1b[>0q".
		answered := make(chan struct{})
		go func() {
			defer close(answered)
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if bytes.Contains(r.term.Output(), []byte("\x1b[>0q")) {
					r.term.Type(xtReply)
					return
				}
				time.Sleep(time.Millisecond)
			}
		}()

		var warn bytes.Buffer
		done := make(chan attachEnd, 1)
		go func() {
			res, err := client.Attach(context.Background(), client.AttachOptions{
				Host: r.ch, Session: id, Settings: client.DefaultSettings(), State: &r.state,
				Interactive: true, In: r.term.TTY, Out: r.term.TTY, Err: &warn,
			})
			done <- attachEnd{res, err}
		}()

		<-answered
		r.term.WaitFor(rawReady)
		r.term.Type("x")
		out := r.term.WaitFor(" XT-OK")
		if !bytes.Contains(out, payload) {
			t.Fatal("session bytes changed during interactive attach")
		}
		r.term.Type(detach)
		e := r.end(done)
		if e.err != nil || !e.res.Detached {
			t.Fatalf("attach end = %+v, %v", e.res, e.err)
		}
		if e.res.Observed.OSC52Writes != 1 {
			t.Fatalf("Observed.OSC52Writes = %d, want 1", e.res.Observed.OSC52Writes)
		}
		if wantWarn {
			if len(e.res.TerminalAdvisories) != 1 || e.res.TerminalAdvisories[0].ID != "CVE-2024-56803" {
				t.Fatalf("TerminalAdvisories = %+v, want CVE-2024-56803", e.res.TerminalAdvisories)
			}
			if !strings.Contains(warn.String(), "ghostty 1.0.0") || !strings.Contains(warn.String(), "CVE-2024-56803") || !strings.Contains(warn.String(), "Try:") {
				t.Fatalf("warn = %q, want ghostty 1.0.0 CVE-2024-56803 warning with Try:", warn.String())
			}
		} else {
			if len(e.res.TerminalAdvisories) != 0 {
				t.Fatalf("TerminalAdvisories = %+v, want empty", e.res.TerminalAdvisories)
			}
			if warn.Len() != 0 {
				t.Fatalf("unexpected warning for safe terminal: %q", warn.String())
			}
		}
	}

	t.Run("affected", func(t *testing.T) {
		runCase(t, "\x1bP>|ghostty 1.0.0\x1b\\\x1b[?62;22c", true)
	})
	t.Run("fixed", func(t *testing.T) {
		runCase(t, "\x1bP>|ghostty 1.0.1\x1b\\\x1b[?62;22c", false)
	})
}
