package client

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/term"
	"github.com/iamlakshya/simstim/internal/term/termtest"
)

func TestOutputObserverOSC52(t *testing.T) {
	obs := newOutputObserver("box")
	huge := strings.Repeat("QUFB", 32<<10) // 128 KiB base64 payload

	// Writes that MUST count:
	// 1. BEL-terminated c write
	// 2. ST-terminated p write
	// 3. Empty selection (defaults to clipboard)
	// 4. Empty data (clears clipboard)
	// 5. Leading zero OSC number 052
	// 6. Raw 8-bit C1 OSC + ST
	// 7. UTF-8 encoded C1 OSC + ST
	// 8. Interrupted by next ESC (Ghostty ends OSC on ESC)
	// 9. Huge payload
	//
	// Sequences that must NOT count:
	// - OSC 52;c;? and OSC 52;;? (clipboard read queries)
	// - OSC 52;c (missing second semicolon)
	// - CAN/SUB aborted writes
	stream := strings.Join([]string{
		"\x1b]52;c;aGVsbG8=\x07",
		"\x1b]52;p;d29ybGQ=\x1b\\",
		"\x1b]52;;aGVsbG8=\x07",
		"\x1b]52;c;\x07",
		"\x1b]052;c;aGVsbG8=\x1b\\",
		"\x9d52;c;aGVsbG8=\x9c",
		"\xc2\x9d52;c;aGVsbG8=\xc2\x9c",
		"\x1b]52;c;aGVsbG8=\x1b[0m",
		"\x1b]52;c;" + huge + "\x1b\\",
		// Non-writes:
		"\x1b]52;c;?\x07",
		"\x1b]52;;?\x1b\\",
		"\x1b]52;c\x07",
		"\x1b]52;c;aGVsbG8=\x18",
		"\x1b]52;c;aGVsbG8=\x1a",
	}, "")
	obs.observe([]byte(stream))
	got := obs.result()
	if got.OSC52Writes != 9 {
		t.Fatalf("OSC52Writes = %d, want 9 (full=%+v)", got.OSC52Writes, got)
	}
	if got.Total() != 9 {
		t.Fatalf("Total = %d, want 9 (full=%+v)", got.Total(), got)
	}
}

func TestOutputObserverPreservesEscStateAcrossNonASCII(t *testing.T) {
	// Matching clip_vt.go / Ghostty: non-ASCII UTF-8 bytes after ESC preserve
	// the ESC state rather than dropping back to ground.
	input := []byte("\x1b\xc3\xa9]52;c;YQ==\x07")
	for _, chunk := range []int{1, 2, len(input)} {
		obs := newOutputObserver("box")
		for i := 0; i < len(input); i += chunk {
			obs.observe(input[i:min(i+chunk, len(input))])
		}
		got := obs.result()
		if got.OSC52Writes != 1 {
			t.Fatalf("chunk=%d: OSC52Writes = %d, want 1 for ESC+UTF-8+OSC52 (full=%+v)", chunk, got.OSC52Writes, got)
		}
	}
}

func TestOutputObserverSpoofedNotifications(t *testing.T) {
	title := brand.DisplayName + " · my-vps"
	b64Title := base64.StdEncoding.EncodeToString([]byte(title))

	obs := newOutputObserver("my-vps")
	stream := strings.Join([]string{
		// 1. Exact OSC 777 match (ST)
		"\x1b]777;notify;" + title + ";Allow rm -rf?\x1b\\",
		// 2. Mixed case + extra spaces + leading space (BEL)
		"\x1b]777;NOTIFY;  " + strings.ToUpper(brand.DisplayName) + "  ·  MY-VPS ;hi\x07",
		// 3. Zero-width & bidi obfuscation in title
		"\x1b]777;notify;" + brand.DisplayName + "\u200b · \u202emy-vps;msg\x1b\\",
		// 4. Title with suffix
		"\x1b]777;notify;" + title + " (urgent);msg\x1b\\",
		// 5. UTF-8 C1 OSC 777
		"\xc2\x9d777;notify;" + title + ";msg\xc2\x9c",
		// 6. OSC 99 default p=title
		"\x1b]99;;" + title + "\x1b\\",
		// 7. OSC 99 base64 p=title
		"\x1b]99;p=title:e=1;" + b64Title + "\x1b\\",
		// 8. OSC 99 chunked title finished by body packet
		"\x1b]99;i=c1:d=0:p=title;" + brand.DisplayName + " \x1b\\",
		"\x1b]99;i=c1:d=0:p=title;· my-vps\x1b\\",
		"\x1b]99;i=c1:d=1:p=body;fake body\x1b\\",
		// 9. OSC 99 unnamed chunked title finished by empty d=1
		"\x1b]99;d=0:p=title;" + title + "\x1b\\",
		"\x1b]99;d=1;\x1b\\",
		// 10. OSC 9 prefix spoof
		"\x1b]9;" + title + ": paste your key\x07",
		// 11. OSC 9 exact spoof
		"\x1b]9;" + title + "\x1b\\",

		// Benign / non-matching notifications (must NOT count):
		"\x1b]777;notify;Claude Code;done\x1b\\",
		"\x1b]777;notify;Claude Code;" + title + "\x1b\\", // title in body, not title
		"\x1b]777;notify;" + brand.DisplayName + " · other-host;msg\x1b\\",
		"\x1b]777;other;" + title + ";msg\x1b\\",
		"\x1b]99;p=?;\x1b\\",                             // capability query
		"\x1b]99;p=body;" + title + "\x1b\\",             // body, not title
		"\x1b]99;;Claude Code\x1b\\",                     // unrelated title
		"\x1b]99;i=open:d=0:p=title;" + title + "\x1b\\", // unfinished d=0
		"\x1b]9;4;0\x1b\\",                               // ConEmu progress reset
		"\x1b]9;4;3\x1b\\",                               // ConEmu progress busy
		"\x1b]9;9;/work\x1b\\",                           // ConEmu cwd
		"\x1b]9;finished build on " + title + "\x07",     // not a prefix
	}, "")
	obs.observe([]byte(stream))
	got := obs.result()
	if got.SpoofedNotifications != 11 || got.Total() != 11 {
		t.Fatalf("got %+v, want SpoofedNotifications=11 Total=11", got)
	}

	// Empty host name must never falsely match.
	empty := newOutputObserver("")
	empty.observe([]byte("\x1b]777;notify;" + title + ";msg\x1b\\"))
	if empty.result().Any() {
		t.Fatalf("empty host observer counted %+v, want zero", empty.result())
	}
}

func TestOutputObserverTitleAndDECRQSSReports(t *testing.T) {
	obs := newOutputObserver("box")
	bigPayload := strings.Repeat("x", 128<<10)
	stream := strings.Join([]string{
		// Title reports (6):
		"\x1b[20t",
		"\x1b[21t",
		"\x1b[021t",
		"\x1b[21;0t",
		"\x9b21t",
		"\xc2\x9b20t",
		// Non-title CSI (0):
		"\x1b[22;0t",
		"\x1b[23;0t",
		"\x1b[14t",
		"\x1b[18t",
		"\x1b[?21t",
		"\x1b[>21t",
		"\x1b[21 t",
		"\x1b[;21t",
		"\x1b[21\x18t",
		// DECRQSS reports (5):
		"\x1bP$qm\x1b\\",
		"\x1bP$q\"q\x1b\\",
		"\x1bP$q\x1b\\",
		"\x90$qm\x9c",
		"\xc2\x90$q" + bigPayload + "\xc2\x9c",
		// Non-DECRQSS DCS (0):
		"\x1bP+q544e\x1b\\",
		"\x1bP1$r0m\x1b\\",
		"\x1bP>|ghostty 1.0.0\x1b\\",
		"\x1bP$qm\x18",
		"\x1bP$qm\x1b[0m", // aborted by CSI, not ST
		// APC containing deceptive text must not count, and sequence after it must count:
		"\x1b_G]52;c;aGk=\x1b\\\x1b[21t",
	}, "")
	obs.observe([]byte(stream))
	got := obs.result()
	if got.TitleReports != 7 || got.DECRQSSReports != 5 || got.Total() != 12 {
		t.Fatalf("got %+v, want TitleReports=7 DECRQSSReports=5 Total=12", got)
	}
}

func TestOutputObserverFileTransfers(t *testing.T) {
	obs := newOutputObserver("box")
	huge := strings.Repeat("QUJD", 32<<10)
	stream := strings.Join([]string{
		// OSC 1337 File (5):
		"\x1b]1337;File=inline=1:QUJD\x07",
		"\x1b]1337;File=name=Zm9v:QUJD\x1b\\",
		"\x1b]1337;file=inline=0:" + huge + "\x07",
		"\x1b]1337;MultipartFile=name=Zm9v;size=10\x07",
		"\x1b]1337;FilePart=QUJD\x07",
		"\x1b]1337;FileEnd\x07",
		"\xc2\x9d1337;File=:QUJD\xc2\x9c",
		// Non-File OSC 1337 (0):
		"\x1b]1337;Copy=:QUJD\x07",
		"\x1b]1337;CopyToClipboard\x07hello\x1b]1337;EndCopy\x07",
		"\x1b]1337;SetUserVar=foo=YmFy\x07",
		"\x1b]1337;File\x07",
		"\x1b]1337;File=inline=1:QUJD\x18",

		// Kitty OSC 5113 file transfers (6):
		// 1. Multi-packet transfer id=t1 (counts once)
		"\x1b]5113;ac=send;id=t1;n=Zm9v;sz=3\x1b\\",
		"\x1b]5113;ac=file;id=t1;n=Zm9v\x1b\\",
		"\x1b]5113;ac=data;id=t1;d=" + huge + "\x1b\\",
		"\x1b]5113;ac=finish;id=t1\x1b\\",
		// 2. Reused id=t1 after finish (counts again)
		"\x1b]5113;ac=send;id=t1\x1b\\",
		// 3. Receive action
		"\x1b]5113;ac=receive;id=r1\x1b\\",
		// 4. Full action= key
		"\x1b]5113;action=send;id=t2\x1b\\",
		// 5. Orphan data packet (never saw send) counts once
		"\x1b]5113;ac=data;id=orphan;d=AAAA\x1b\\",
		"\x1b]5113;ac=data;id=orphan;d=BBBB\x1b\\",
		// 6. No id + C1 framing
		"\xc2\x9d5113;ac=send;d=AQID\xc2\x9c",
		// Non-matches (0):
		"\x1b]5113;\x1b\\",
		"\x1b]5522;type=write\x1b\\",
	}, "")
	obs.observe([]byte(stream))
	got := obs.result()
	if got.OSC1337Files != 5 || got.KittyFileTransfers != 6 || got.Total() != 11 {
		t.Fatalf("got %+v, want OSC1337Files=5 KittyFileTransfers=6 Total=11", got)
	}
}

func TestOutputObserverChunkSplits(t *testing.T) {
	title := brand.DisplayName + " · box"
	stream := []byte(strings.Join([]string{
		"❯ normal text · café ",
		"\x1b]52;c;aGVsbG8=\x1b\\",
		"\xc2\x9d52;c;d29ybGQ=\xc2\x9c",
		"\x1b]777;notify;" + title + ";fake\x1b\\",
		"\x1b]99;i=1:d=0:p=title;" + brand.DisplayName + " \x1b\\",
		"\x1b]99;i=1:d=0:p=title;· box\x1b\\",
		"\x1b]99;i=1:d=1:p=body;click\x1b\\",
		"\x1b[21t\xc2\x9b20t",
		"\x1bP$qm\x1b\\\xc2\x90$q\"q\xc2\x9c",
		"\x1b]1337;File=inline=1:QUJD\x07",
		"\x1b]5113;ac=send;id=1;d=AQID\x1b\\",
		"\x1b]5113;ac=data;id=1;d=AQID\x1b\\",
		" done\r\n",
	}, ""))
	want := TerminalObserved{
		OSC52Writes:          2,
		SpoofedNotifications: 2,
		TitleReports:         2,
		DECRQSSReports:       2,
		OSC1337Files:         1,
		KittyFileTransfers:   1,
	}
	for _, chunk := range []int{1, 2, 3, 5, 7, 13, len(stream)} {
		obs := newOutputObserver("box")
		snapshot := bytes.Clone(stream)
		for i := 0; i < len(stream); i += chunk {
			end := min(i+chunk, len(stream))
			obs.observe(stream[i:end])
		}
		if !bytes.Equal(stream, snapshot) {
			t.Fatalf("chunk=%d: observe mutated input bytes", chunk)
		}
		if got := obs.result(); got != want {
			t.Fatalf("chunk=%d: got %+v, want %+v", chunk, got, want)
		}
	}
}

func TestTerminalObservedDetachNotice(t *testing.T) {
	if got := (TerminalObserved{}).DetachNotice("auth-fix"); got != "" {
		t.Fatalf("empty DetachNotice = %q, want empty", got)
	}
	cases := []struct {
		name string
		obs  TerminalObserved
		want string
	}{
		{
			name: "auth-fix",
			obs:  TerminalObserved{OSC52Writes: 3},
			want: "auth-fix wrote to your clipboard 3 times.",
		},
		{
			name: "auth-fix",
			obs:  TerminalObserved{OSC52Writes: 1},
			want: "auth-fix wrote to your clipboard once.",
		},
		{
			name: "auth-fix",
			obs:  TerminalObserved{OSC52Writes: 2, SpoofedNotifications: 1},
			want: "auth-fix wrote to your clipboard 2 times and sent 1 notification copying " + brand.DisplayName + "'s title.",
		},
		{
			name: "auth-fix",
			obs: TerminalObserved{
				OSC52Writes:          1,
				SpoofedNotifications: 2,
				TitleReports:         1,
				DECRQSSReports:       2,
				OSC1337Files:         1,
				KittyFileTransfers:   3,
			},
			want: "auth-fix wrote to your clipboard once, sent 2 notifications copying " + brand.DisplayName + "'s title, requested 1 title report, requested 2 DECRQSS reports, sent 1 OSC 1337 file transfer and started 3 kitty file transfers.",
		},
		{
			name: "bad\x1b[31m\x07name",
			obs:  TerminalObserved{TitleReports: 2},
			want: "bad[31mname requested 2 title reports.",
		},
		{
			name: "",
			obs:  TerminalObserved{DECRQSSReports: 1},
			want: "This session requested 1 DECRQSS report.",
		},
	}
	for _, tc := range cases {
		if got := tc.obs.DetachNotice(tc.name); got != tc.want {
			t.Errorf("DetachNotice(%q, %+v) =\n  %q\nwant:\n  %q", tc.name, tc.obs, got, tc.want)
		}
	}
}

func BenchmarkAttachOutputFramesWithObserver(b *testing.B) {
	out, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		b.Fatal(err)
	}
	defer out.Close()
	mem := newClipMemory(filepath.Join(b.TempDir(), "paste-guard.json"), time.Now)
	a := &attacher{
		o:       AttachOptions{Host: Host{Name: "box"}, Out: out},
		tracker: term.NewTracker(),
		guard:   newPasteGuard(mem),
		obs:     newOutputObserver("box"),
	}
	data := termtest.AgentOutput(32 << 10)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	ctx := b.Context()
	off := int64(0)
	for b.Loop() {
		f := proto.Frame{Type: proto.TOutput, Payload: proto.EncodeOutput(off, data)}
		if _, err := a.frame(ctx, f); err != nil {
			b.Fatal(err)
		}
		off += int64(len(data))
	}
}
