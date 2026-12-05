package api

// Status sequence sources reported by the holder's passive terminal output
// reader: OSC 7501 (Program Status Protocol) and OSC 133 (FinalTerm shell
// prompt marks).
const (
	SourceOSC7501 = "osc7501"
	SourceOSC133  = "osc133"
)

// IsStatusSequenceSource reports whether source came from a passive terminal
// status sequence (OSC 7501 or OSC 133), where StateErrored describes an error
// reported by a running program or command rather than an exited session.
func IsStatusSequenceSource(source string) bool {
	return source == SourceOSC7501 || source == SourceOSC133
}

// StatusEnded reports whether a session with state and source has no running
// agent process: it exited, failed to run or exited non-zero, was stopped, or
// lost its holder. A live error reported through OSC 7501 or OSC 133 keeps
// the session running.
func StatusEnded(state, source string) bool {
	if !IsEndedState(state) {
		return false
	}
	if state == StateErrored && IsStatusSequenceSource(source) {
		return false
	}
	return true
}
