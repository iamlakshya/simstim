package tui

import (
	"os"
	"time"

	"github.com/muesli/cancelreader"

	"github.com/iamlakshya/simstim/internal/keyread"
)

const demoAttachReleaseWait = 5 * time.Second

var (
	openDemoAttachReader = cancelreader.NewReader
	demoReleaseAfter     = time.After
)

// demoInput starts another read only after the agent has handled the last
// chunk. Detach therefore leaves no pending read on an uncancellable console.
type demoInput struct {
	stream   *keyread.Stream
	keys     chan []byte
	readDone <-chan struct{}
}

// startDemoInput leaves the first read parked until the caller enters raw mode.
func startDemoInput(in *os.File) (*demoInput, error) {
	ch := make(chan []byte)
	s, err := keyread.StartStream(in, keyread.StreamOptions{
		Open:        openDemoAttachReader,
		Ch:          ch,
		BufSize:     256,
		ReleaseWait: demoAttachReleaseWait,
		After:       demoReleaseAfter,
	})
	if err != nil {
		return nil, err
	}
	return &demoInput{stream: s, keys: ch, readDone: s.Done()}, nil
}

func (d *demoInput) ask() {
	if d != nil && d.stream != nil {
		d.stream.Ask()
	}
}

func (d *demoInput) finish() bool {
	if d == nil || d.stream == nil {
		return false
	}
	return d.stream.Finish()
}
