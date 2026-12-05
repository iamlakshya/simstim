package client

import (
	"context"
	"time"

	xterm "golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/client/hostbinaries"
)

// SetLeasePeriod lets tests renew leases faster. It returns a function that
// puts the old period back.
func SetLeasePeriod(d time.Duration) func() {
	old := leasePeriod
	leasePeriod = d
	return func() { leasePeriod = old }
}

// SetEscFlush changes how long the input filter may hold an unfinished key
// sequence. It returns a function that puts the old time back.
func SetEscFlush(d time.Duration) func() {
	old := escFlush
	escFlush = d
	return func() { escFlush = old }
}

// AnswersPings reports whether RoundTrip times c's host with pings.
func AnswersPings(c *Conn) bool { return !c.noPong.Load() }

// ForgetClipMemory drops what s holds of the paste guard's memory, as a new
// client process would start. The file stays.
func (s *Store) ForgetClipMemory() {
	if s == nil {
		return
	}
	s.clipMu.Lock()
	defer s.clipMu.Unlock()
	clear(s.clipMems)
}

// SetAttachTermRestore replaces the terminal restore function used by Attach
// for the rest of a test and returns a function that puts the old one back.
func SetAttachTermRestore(fn func(int, *xterm.State) error) func() {
	old := attachTermRestore
	attachTermRestore = fn
	return func() { attachTermRestore = old }
}

// SetDropRead runs f after the guard opened the files of a drop and before
// the client reads them. It returns a function that takes it away.
func SetDropRead(f func()) func() {
	dropRead = f
	return func() { dropRead = nil }
}

// FlushClipMemory waits until s's clipboard writes are in the paste guard's
// file, and its journal is folded.
func (s *Store) FlushClipMemory() {
	if s == nil {
		return
	}
	s.clipMu.Lock()
	mems := make([]*clipMemory, 0, len(s.clipMems))
	for _, m := range s.clipMems {
		mems = append(mems, m)
	}
	s.clipMu.Unlock()
	for _, m := range mems {
		m.flush(context.Background(), 10*time.Second)
	}
}

// SetRequestStage makes f see each stage of a request (requestStage), for
// the rest of a test. It returns a function that puts the old one back.
func SetRequestStage(f func(stage string)) func() {
	old := requestStage
	requestStage = f
	return func() { requestStage = old }
}

// SetHelperDigests replaces the helper digest lookup for the rest of a test.
// It returns a function that puts the old lookup back.
func SetHelperDigests(fn func() []hostbinaries.HelperDigest) func() {
	old := helperDigestsOverride
	helperDigestsOverride = fn
	return func() { helperDigestsOverride = old }
}

// SetEnsureHelpers replaces Probe's EnsureHelpers hook for the rest of a test.
// It returns a function that puts the old hook back.
func SetEnsureHelpers(fn func(context.Context) error) func() {
	old := ensureHelpers
	ensureHelpers = fn
	return func() { ensureHelpers = old }
}

// AttachPortHooks bundles test overrides for attachPortForwarder in external
// client_test integration tests.
type AttachPortHooks struct {
	PollInterval time.Duration
	InitialDelay time.Duration
	IsFree       func(context.Context, int) bool
	PickFree     func(context.Context) int
	Dial         func(context.Context, Host) (*Conn, error)
	Ports        func(context.Context, *Conn, string) ([]Port, error)
	StartForward func(context.Context, Host, ForwardPair) (chan struct{}, error)
}

// SetAttachPortHooksForTest swaps attach port forwarding hooks and returns a
// restore function for t.Cleanup.
func SetAttachPortHooksForTest(h AttachPortHooks) func() {
	origPoll, origDelay := attachPortPollInterval, attachPortInitialDelay
	origFree, origPick := attachPortIsFree, attachPickFreePort
	origDial, origPorts, origStart := attachDialForPorts, attachSessionPorts, attachStartForward

	if h.PollInterval > 0 {
		attachPortPollInterval = h.PollInterval
	}
	attachPortInitialDelay = h.InitialDelay
	if h.IsFree != nil {
		attachPortIsFree = h.IsFree
	}
	if h.PickFree != nil {
		attachPickFreePort = h.PickFree
	}
	if h.Dial != nil {
		attachDialForPorts = h.Dial
	}
	if h.Ports != nil {
		attachSessionPorts = h.Ports
	}
	if h.StartForward != nil {
		attachStartForward = h.StartForward
	}

	return func() {
		attachPortPollInterval, attachPortInitialDelay = origPoll, origDelay
		attachPortIsFree, attachPickFreePort = origFree, origPick
		attachDialForPorts, attachSessionPorts, attachStartForward = origDial, origPorts, origStart
	}
}
