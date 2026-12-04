package host

import (
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestScannerSignals(t *testing.T) {
	cases := map[string][]outSignal{
		"plain text":                                            nil,
		"\x07":                                                  {sigBell},
		"\x1b]9;Build finished\x07":                             {sigNotify},
		"\x1b]9;9;/home/me\x1b\\":                               nil, // ConEmu: report the folder
		"\x1b]9;4;1;50\x07":                                     {sigProgressBusy},
		"\x1b]9;4;0\x07":                                        {sigProgressDone},
		"\x1b]777;notify;Title;Body\x1b\\":                      {sigNotify},
		"\x1b]99;i=x:p=?;\x1b\\":                                nil, // kitty: capability query
		"\x1b]99;i=1:d=0;Hello\x1b\\":                           {sigNotify},
		"\x1b]0;title with \x07":                                {sigTitle}, // BEL ends the OSC, it is not a bell
		"\x1b[31mred\x1b[0m\x1b]8;;url\x07x":                    nil,
		"\x1b]7501;?\x1b\\":                                     nil, // OSC 7501 capability query
		"\x1b]7501;state=working\x1b\\":                         {sigStatus7501},
		"\x1b]7501;state=blocked:kind=permission\x07":           {sigStatus7501},
		"\x1b]7501;state=error:msg=build failed\x1b\\":          {sigStatus7501},
		"\x1b]7501;state=clear\x1b\\":                           {sigStatus7501},
		"\x1b]7501;state=working:id=sub\x1b\\":                  nil, // scoped subtask update leaves root status alone
		"\x1b]7501;state=blocked:id=sub:msg=ok\x1b\\":           nil, // scoped subtask blocked leaves root status alone
		"\x1b]7501;state=error:id=sub:msg=fail\x1b\\":           nil, // scoped subtask error leaves root status alone
		"\x1b]7501;state=clear:id=sub\x1b\\":                    nil, // child clear leaves root status alone
		"\x1b]7501;state=bogus\x1b\\":                           nil,
		"\x1b]133;A\x07":                                        {sigPromptStart},
		"\x1b]133;B\x1b\\":                                      {sigPromptEnd},
		"\x1b]133;C\x07":                                        {sigCmdStart},
		"\x1b]133;D;0\x07":                                      {sigCmdDone},
		"\x1b]133;D;2;aid=99\x1b\\":                             {sigCmdDone},
		"\x1b]133;P;k=i\x07":                                    nil,
		"\x1b_Ga=T,f=100;AAAA\x07\x1b\\":                        nil,             // Kitty APC ignores payload letters and BEL until ST
		"\x1bPtmux;payload\x07\x1b\\":                           nil,             // DCS ignores payload letters and BEL until ST
		"\x1b_Ga=T,f=100;unclosed\x1b]7501;state=working\x07":   {sigStatus7501}, // ESC ] ends unclosed APC and starts OSC
		"\x1bPtmux;\x1b\x1b]7501;state=error\x07":               {sigStatus7501}, // ESC ESC ] ends DCS and starts OSC
		"\x1b_Ga=T;unclosed\x1b[0m\x07":                         {sigBell},       // ESC [ ends unclosed APC and recovers before BEL
		"\x1b^private message\x07\x1b\\":                        nil,             // PM control string ignores BEL until ST
		"\x1bXsos string\x07\x1b\\":                             nil,             // SOS control string ignores BEL until ST
		"\x1b_Ga=T;data\x1b\\\x07\x1b]7501;state=working\x1b\\": {sigBell, sigStatus7501},
		"\x1b_Ga=T;aborted\x18\x07":                             {sigBell}, // CAN ends APC
		"\x1b]7501;state=working:msg=x\x18\x1b\\":               nil,       // CAN cancels OSC before ST
		"\x1b]7501;state=blocked:msg=y\x1a\x1b\\":               nil,       // SUB cancels OSC before ST
		"\x1b]7501;state=working:msg=x\x18\x07":                 {sigBell}, // CAN cancels OSC; trailing BEL is plain bell
		"\x1b]7501;state=blocked:msg=y\x1a\x07":                 {sigBell}, // SUB cancels OSC; trailing BEL is plain bell
		"\x1b]7501;state=working\x1b\x18\x1b\\":                 nil,       // CAN after ESC in OSC cancels without emitting status
		"\x1b]9;aborted\x18\x07":                                {sigBell}, // CAN cancels OSC 9 notify
	}
	for in, want := range cases {
		var s scanner
		var got []outSignal
		// Feed one byte at a time, to check that state carries across chunks.
		for i := range len(in) {
			s.feed([]byte{in[i]}, func(x outSignal) { got = append(got, x) })
		}
		if len(got) != len(want) {
			t.Errorf("%q: got %v, want %v", in, got, want)
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%q: got %v, want %v", in, got, want)
			}
		}
	}
}

func TestScannerParsesOSC7501AndOSC133Details(t *testing.T) {
	cases := []struct {
		name       string
		in         string
		wantState  string
		wantReason string
		wantClear  bool
	}{
		{
			name:      "working",
			in:        "\x1b]7501;state=working:progress=40:app=cargo\x1b\\",
			wantState: StateWorking,
		},
		{
			name:      "idle",
			in:        "\x1b]7501;state=idle\x07",
			wantState: StateIdle,
		},
		{
			name:      "done maps to idle",
			in:        "\x1b]7501;state=done\x1b\\",
			wantState: StateIdle,
		},
		{
			name:       "blocked with kind and base64 msg",
			in:         "\x1b]7501;state=blocked:kind=permission:app=terraform:msg=QXBwbHkgMyB0byBhZGQsIDEgdG8gY2hhbmdlLCAwIHRvIGRlc3Ryb3k/\x1b\\",
			wantState:  StateNeedsInput,
			wantReason: "permission: Apply 3 to add, 1 to change, 0 to destroy?",
		},
		{
			name:       "blocked with kind only",
			in:         "\x1b]7501;state=blocked:kind=auth\x07",
			wantState:  StateNeedsInput,
			wantReason: "auth",
		},
		{
			name:       "blocked with semicolon separator and plain msg",
			in:         "\x1b]7501;state=blocked;kind=question;msg=Keep port 8080: open?\x1b\\",
			wantState:  StateNeedsInput,
			wantReason: "question: Keep port 8080: open?",
		},
		{
			name:       "blocked with padded base64 control chars cleaned",
			in:         "\x1b]7501;state=blocked:kind=permission:msg=QWx0CmxpbmU=\x1b\\",
			wantState:  StateNeedsInput,
			wantReason: "permission: Alt line",
		},
		{
			name:       "error with plain msg",
			in:         "\x1b]7501;state=error:msg=build failed\x1b\\",
			wantState:  StateErrored,
			wantReason: "build failed",
		},
		{
			name:       "error with title fallback",
			in:         "\x1b]7501;state=error:title=Q29tcGlsZSBlcnJvcg==\x1b\\",
			wantState:  StateErrored,
			wantReason: "Compile error",
		},
		{
			name:      "clear",
			in:        "\x1b]7501;state=clear\x1b\\",
			wantClear: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var s scanner
			var got oscStatus
			seen := false
			buf := []byte(tc.in)
			orig := append([]byte(nil), buf...)
			for i := range buf {
				s.feed(buf[i:i+1], func(sig outSignal) {
					if sig == sigStatus7501 {
						seen = true
						got = s.status7501
					}
				})
			}
			if string(buf) != string(orig) {
				t.Fatal("scanner mutated input slice")
			}
			if !seen {
				t.Fatalf("expected sigStatus7501 for %q", tc.in)
			}
			if got.state != tc.wantState || got.reason != tc.wantReason || got.clear != tc.wantClear {
				t.Fatalf("got %+v, want {state:%q reason:%q clear:%v}", got, tc.wantState, tc.wantReason, tc.wantClear)
			}
		})
	}

	t.Run("OSC 133 exit codes", func(t *testing.T) {
		for _, tc := range []struct {
			in      string
			hasCode bool
			code    int
		}{
			{"\x1b]133;D\x07", false, 0},
			{"\x1b]133;D;0\x07", true, 0},
			{"\x1b]133;D;1\x1b\\", true, 1},
			{"\x1b]133;D;127;aid=42\x07", true, 127},
			{"\x1b]133;D;aid=42\x07", false, 0},
		} {
			var s scanner
			seen := false
			s.feed([]byte(tc.in), func(sig outSignal) {
				if sig == sigCmdDone {
					seen = true
				}
			})
			if !seen || s.hasCmdExitCode != tc.hasCode || s.cmdExitCode != tc.code {
				t.Errorf("%q: seen=%v has=%v code=%d, want true %v %d", tc.in, seen, s.hasCmdExitCode, s.cmdExitCode, tc.hasCode, tc.code)
			}
		}
	})
}

func TestScreenModelSeesTheAlternateScreen(t *testing.T) {
	m := newScreenModel(80, 24)
	if m.altScreen() {
		t.Fatal("a fresh screen is full screen")
	}
	m.feed([]byte("\x1b[?1049h"))
	if !m.altScreen() {
		t.Fatal("1049h did not switch to the alternate screen")
	}
	m.feed([]byte("\x1b[?1049l"))
	if m.altScreen() {
		t.Fatal("1049l did not switch back")
	}
	var off *screenModel
	if off.altScreen() {
		t.Fatal("a nil model is full screen")
	}
}

func TestUpdateStatusDirtyOnStatusSequenceOnly(t *testing.T) {
	now := time.Now()
	h := &Holder{
		m: &Manifest{
			Status: Status{State: StateWorking, Source: "start"},
		},
		lastOut: now,
	}
	h.updateStatus()
	if h.dirty {
		t.Fatalf("working(start) -> working(output) marked manifest dirty; source=%q", h.m.Status.Source)
	}
	if h.m.Status.Source != "start" {
		t.Fatalf("working(start) -> working(output) changed source to %q", h.m.Status.Source)
	}

	h.osc7501 = oscStatus{state: StateWorking}
	h.updateStatus()
	if !h.dirty {
		t.Fatal("working(start) -> working(osc7501) did not mark manifest dirty")
	}
	if h.m.Status.Source != api.SourceOSC7501 {
		t.Fatalf("got status %+v, want source=%q", h.m.Status, api.SourceOSC7501)
	}

	h.osc7501 = oscStatus{state: StateNeedsInput, reason: "Approve?"}
	h.updateStatus()
	h.dirty = false
	h.osc7501 = oscStatus{state: StateNeedsInput, reason: "Approve edit?"}
	h.updateStatus()
	if !h.dirty || h.m.Status.Reason != "Approve edit?" {
		t.Fatalf("same-state reason update: dirty=%v status=%+v", h.dirty, h.m.Status)
	}

	// Same-state upgrade from passive output to an authoritative hook updates source.
	h2 := &Holder{
		m:       &Manifest{Status: Status{State: StateWorking, Source: "output"}},
		lastOut: now,
	}
	h2.hookBusy = true
	h2.updateStatus()
	if !h2.dirty || h2.m.Status.Source != "hook" {
		t.Fatalf("working(output) -> working(hook): dirty=%v status=%+v", h2.dirty, h2.m.Status)
	}
}

func TestOSC7501SubtaskIDLeavesRootStatusAlone(t *testing.T) {
	now := time.Now()
	h := &Holder{
		m: &Manifest{
			Status: Status{State: StateIdle, Source: "quiet"},
		},
		lastOut: now.Add(-10 * time.Second),
	}
	// Root sets working, then a subtask emits blocked, error, and clear with id=sub.
	seq := "\x1b]7501;state=working\x1b\\" +
		"\x1b]7501;state=blocked:id=sub:kind=permission:msg=subtask\x1b\\" +
		"\x1b]7501;state=error:id=sub:msg=boom\x1b\\" +
		"\x1b]7501;state=clear:id=sub\x1b\\"
	h.scan.feed([]byte(seq), func(sig outSignal) {
		h.applyScanSignal(sig)
	})
	h.updateStatus()
	if h.m.Status.State != StateWorking || h.m.Status.Source != api.SourceOSC7501 || h.m.Status.Reason != "" {
		t.Fatalf("after scoped subtask set+clear, status = %+v, want working(osc7501) with empty reason", h.m.Status)
	}
	// Root clear still resets root status cleanly.
	h.scan.feed([]byte("\x1b]7501;state=clear\x1b\\"), func(sig outSignal) {
		h.applyScanSignal(sig)
	})
	h.updateStatus()
	if h.m.Status.State != StateIdle || h.m.Status.Source != "quiet" {
		t.Fatalf("after root clear, status = %+v, want idle(quiet)", h.m.Status)
	}
}
