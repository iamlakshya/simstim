package api

import "testing"

func TestStatusEndedAndSequenceSources(t *testing.T) {
	if !IsStatusSequenceSource(SourceOSC7501) || !IsStatusSequenceSource(SourceOSC133) {
		t.Fatal("OSC 7501 and OSC 133 must count as status sequence sources")
	}
	for _, src := range []string{"", "process", "hook", "notify", "guest", "sandbox", "output", "quiet"} {
		if IsStatusSequenceSource(src) {
			t.Errorf("IsStatusSequenceSource(%q) = true, want false", src)
		}
	}

	cases := []struct {
		state, source string
		want          bool
	}{
		{StateWorking, "output", false},
		{StateIdle, "quiet", false},
		{StateNeedsInput, SourceOSC7501, false},
		{StateErrored, SourceOSC7501, false},
		{StateErrored, SourceOSC133, false},
		{StateErrored, "process", true},
		{StateErrored, "guest", true},
		{StateErrored, "sandbox", true},
		{StateErrored, "", true},
		{StateExited, "process", true},
		{StateLost, "", true},
		{StateStopped, "user", true},
	}
	for _, c := range cases {
		if got := StatusEnded(c.state, c.source); got != c.want {
			t.Errorf("StatusEnded(%q, %q) = %v, want %v", c.state, c.source, got, c.want)
		}
	}
}
