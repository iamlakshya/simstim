package term

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestTrackerKittyAndModes(t *testing.T) {
	tr := NewTracker()
	tr.Feed([]byte("\x1b[>1u\x1b[?2004h\x1b[?1000;1006h\x1b[?1049h\x1b[>3u\x1b[?25l\x1b[2 q"))
	m := tr.M
	if !m.AltScreen || len(m.KittyMain) != 1 || len(m.KittyAlt) != 1 || m.KittyAlt[0] != 3 {
		t.Fatalf("modes: %+v", m)
	}
	if !m.Private[2004] || !m.Private[1000] || !m.Private[1006] || m.Private[25] || m.CursorShape != 2 {
		t.Fatalf("private modes: %+v", m.Private)
	}
	reset := string(m.ResetSequence())
	for _, want := range []string{"\x1b[<1u\x1b[?1049l\x1b[<1u", "\x1b[?2004l", "\x1b[?1000l", "\x1b[?25h", "\x1b[0 q"} {
		if !strings.Contains(reset, want) {
			t.Errorf("reset lacks %q: %q", want, reset)
		}
	}
	if strings.Contains(reset, "\x1bc") {
		t.Fatal("reset must never contain RIS")
	}
	restore := string(m.RestoreSequence())
	for _, want := range []string{"\x1b[>1u\x1b[?1049h\x1b[>3u", "\x1b[?2004h", "\x1b[?25l", "\x1b[2 q"} {
		if !strings.Contains(restore, want) {
			t.Errorf("restore lacks %q: %q", want, restore)
		}
	}
}

func TestTrackerPopAndLeaveAlt(t *testing.T) {
	tr := NewTracker()
	tr.Feed([]byte("\x1b[>1u\x1b[>5u\x1b[<u\x1b[?1049h\x1b[>1u\x1b[?1049l"))
	if tr.M.AltScreen || len(tr.M.KittyMain) != 1 || tr.M.KittyMain[0] != 1 {
		t.Fatalf("modes: %+v", tr.M)
	}
	tr.Feed([]byte("\x1bc"))
	if len(tr.M.KittyMain) != 0 {
		t.Fatal("RIS should reset the tracker")
	}
	tr.Feed([]byte("\x1b[38;2;1"))
	if !tr.Pending() {
		t.Fatal("Tracker.Pending() = false mid-CSI, want true")
	}
	tr.Feed([]byte(";2;3m"))
	if tr.Pending() {
		t.Fatal("Tracker.Pending() = true after completing CSI, want false")
	}
}

func TestTrackerBoundsOSC4Colors(t *testing.T) {
	tr := NewTracker()
	for i := 256; i < 1500; i++ {
		tr.Feed([]byte(fmt.Sprintf("\x1b]4;%d;rgb:00/00/00\x07", i)))
	}
	tr.Feed([]byte("\x1b]4;-1;rgb:00/00/00\x07\x1b]4;+1;rgb:00/00/00\x07\x1b]4;abc;rgb:00/00/00\x07\x1b]4;1\x07"))
	if len(tr.M.Colors) != 0 {
		t.Fatalf("invalid OSC 4 indices stored %d entries: %v", len(tr.M.Colors), tr.M.Colors)
	}
	tr.Feed([]byte("\x1b]4;0;rgb:11/22/33\x07\x1b]4;01;rgb:44/55/66\x07\x1b]4;1;rgb:77/88/99\x07\x1b]4;255;rgb:aa/bb/cc\x07"))
	if len(tr.M.Colors) != 3 {
		t.Fatalf("valid OSC 4 indices stored %d entries, want 3: %v", len(tr.M.Colors), tr.M.Colors)
	}
	if got := string(tr.M.Colors["4;1"]); got != "\x1b]4;1;rgb:77/88/99\x07" {
		t.Errorf("canonicalised OSC 4;1 = %q", got)
	}
}

func TestTrackerResetsHighlightColors(t *testing.T) {
	tr := NewTracker()
	tr.Feed([]byte("\x1b]17;rgb:11/22/33\x07\x1b]19;rgb:44/55/66\x07"))
	reset := string(tr.M.ResetSequence())
	for _, want := range []string{"\x1b]117\x1b\\", "\x1b]119\x1b\\"} {
		if !strings.Contains(reset, want) {
			t.Errorf("ResetSequence lacks %q: %q", want, reset)
		}
	}
}

func TestTrackerPreservesKittySetFlags(t *testing.T) {
	tr := NewTracker()
	tr.Feed([]byte("\x1b[=5u"))
	if tr.M.KittyMainSetFlags != 5 {
		t.Fatalf("KittyMainSetFlags = %d, want 5", tr.M.KittyMainSetFlags)
	}
	if restore := string(tr.M.RestoreSequence()); !strings.Contains(restore, "\x1b[=5;1u") {
		t.Errorf("RestoreSequence = %q, want =5;1u", restore)
	}
	if reset := string(tr.M.ResetSequence()); !strings.Contains(reset, "\x1b[=0;1u") {
		t.Errorf("ResetSequence = %q, want =0;1u", reset)
	}
	// Mode 2 ORs bits, mode 3 clears bits.
	tr.Feed([]byte("\x1b[=8;2u\x1b[=1;3u"))
	if tr.M.KittyMainSetFlags != 12 {
		t.Fatalf("KittyMainSetFlags after mode 2/3 = %d, want 12", tr.M.KittyMainSetFlags)
	}
	if restore := string(tr.M.RestoreSequence()); !strings.Contains(restore, "\x1b[=12;1u") {
		t.Errorf("RestoreSequence = %q, want =12;1u", restore)
	}
	tr.Feed([]byte("\x1b[=0;1u"))
	if tr.M.KittyMainSetFlags != 0 {
		t.Fatalf("KittyMainSetFlags after clear = %d, want 0", tr.M.KittyMainSetFlags)
	}
	if restore := string(tr.M.RestoreSequence()); strings.Contains(restore, "=0;1u") || strings.Contains(restore, "=1;1u") {
		t.Errorf("RestoreSequence unexpectedly emitted kitty set after clear: %q", restore)
	}
}

func TestTrackerKittySetFlagsPerScreen(t *testing.T) {
	tr := NewTracker()
	tr.Feed([]byte("\x1b[>1u\x1b[?1049h\x1b[=5u"))
	if tr.M.KittyMainSetFlags != 0 || tr.M.KittyAltSetFlags != 5 {
		t.Fatalf("set flags = (main=%d, alt=%d), want (0, 5)", tr.M.KittyMainSetFlags, tr.M.KittyAltSetFlags)
	}
	restore := string(tr.M.RestoreSequence())
	if !strings.Contains(restore, "\x1b[>1u\x1b[?1049h\x1b[=5;1u") {
		t.Fatalf("RestoreSequence = %q, want main push before ?1049h and alt =5;1u after", restore)
	}
	if idx := strings.Index(restore, "\x1b[?1049h"); strings.Contains(restore[:idx], "=5;1u") {
		t.Fatalf("RestoreSequence polluted main screen before ?1049h: %q", restore)
	}
	reset := string(tr.M.ResetSequence())
	if !strings.Contains(reset, "\x1b[=0;1u\x1b[?1049l\x1b[<1u") {
		t.Fatalf("ResetSequence = %q, want alt =0;1u before ?1049l and main pop after", reset)
	}
	// Soft reset (DECSTR) keeps both screens' set flags.
	tr.Feed([]byte("\x1b[!p"))
	if tr.M.KittyAltSetFlags != 5 {
		t.Fatalf("DECSTR cleared KittyAltSetFlags: got %d", tr.M.KittyAltSetFlags)
	}
	// Leaving and re-entering alt screen clears old alt set flags.
	tr.Feed([]byte("\x1b[?1049l\x1b[?1049h"))
	if tr.M.KittyAltSetFlags != 0 {
		t.Fatalf("re-entering alt screen kept stale KittyAltSetFlags = %d", tr.M.KittyAltSetFlags)
	}
}

func TestTrackerFastPathMatchesParser(t *testing.T) {
	feedRef := func(tr *Tracker, p []byte) {
		tr.p.Feed(p, func(tok Token) {
			switch tok.Kind {
			case CSI:
				tr.csiToken(tok)
			case Esc:
				tr.escToken(tok)
			case OSC:
				tr.oscToken(tok)
			default:
			}
		})
	}

	stream := []byte(
		"plain \x1b[38;2;1;2;3m\x1b[1;1H\x1b[2K\x1b[0m" +
			"\x1b[>1u\x1b[?2004h\x1b[?1000;1006h\x1b[?1049h\x1b[=5u\x1b[>4;2m\x1b[2 q\x1b[3;20r" +
			"\x1b]0;title\a\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\" +
			"\x1b]4;1;rgb:11/22/33\x07\x1b]17;rgb:aa/bb/cc\x1b\\" +
			"\x1bP+q544e\x1b\\\x1b_Ga=q\x1b\\" +
			"\x1b=\x1b[4h\x1b[12\x1b[?25l\x1b[>4n\x1b[!p\x1b[?2026h\x1b[?2026l\x1b[38;2;1",
	)

	// 1. Every two-part split matches reference Parser.Feed in Modes and Pending().
	for cut := range len(stream) + 1 {
		fast, ref := NewTracker(), NewTracker()
		fast.Feed(stream[:cut])
		feedRef(ref, stream[:cut])
		if fast.Pending() != ref.Pending() || !reflect.DeepEqual(fast.M, ref.M) {
			t.Fatalf("cut %d prefix mismatch:\nfast=%+v (pending=%v)\nref =%+v (pending=%v)", cut, fast.M, fast.Pending(), ref.M, ref.Pending())
		}
		fast.Feed(stream[cut:])
		feedRef(ref, stream[cut:])
		if fast.Pending() != ref.Pending() || !reflect.DeepEqual(fast.M, ref.M) {
			t.Fatalf("cut %d suffix mismatch:\nfast=%+v (pending=%v)\nref =%+v (pending=%v)", cut, fast.M, fast.Pending(), ref.M, ref.Pending())
		}
	}

	// 2. One byte at a time matches reference Parser.Feed.
	fast, ref := NewTracker(), NewTracker()
	for i := range stream {
		fast.Feed(stream[i : i+1])
		feedRef(ref, stream[i:i+1])
		if fast.Pending() != ref.Pending() || !reflect.DeepEqual(fast.M, ref.M) {
			t.Fatalf("byte %d mismatch:\nfast=%+v (pending=%v)\nref =%+v (pending=%v)", i, fast.M, fast.Pending(), ref.M, ref.Pending())
		}
	}

	// 3. Runaway CSI (> maxSeq) followed by a tracked mode matches reference.
	runaway := append([]byte("\x1b["), []byte(strings.Repeat("1;", maxSeq/2+4))...)
	runaway = append(runaway, "\x1b[?2004h"...)
	fastRun, refRun := NewTracker(), NewTracker()
	fastRun.Feed(runaway)
	feedRef(refRun, runaway)
	if fastRun.Pending() != refRun.Pending() || !reflect.DeepEqual(fastRun.M, refRun.M) {
		t.Fatalf("runaway mismatch:\nfast=%+v (pending=%v)\nref =%+v (pending=%v)", fastRun.M, fastRun.Pending(), refRun.M, refRun.Pending())
	}
}
