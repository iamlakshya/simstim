package keyread

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReadKey(t *testing.T) {
	src := newFake()
	r := New(src)
	src.write("aé𝄞\x1b[A\x1bOB\x1b[1;5C\r\x03\x04\x7f\x15\x17\x10\x0e\x01")
	want := []Key{{Kind: Rune, Rune: 'a'}, {Kind: Rune, Rune: 'é'}, {Kind: Rune, Rune: '𝄞'}, {Kind: Up}, {Kind: Down}, {Kind: Other}, {Kind: Enter}, {Kind: CtrlC},
		{Kind: CtrlD}, {Kind: Backspace}, {Kind: CtrlU}, {Kind: CtrlW}, {Kind: CtrlP}, {Kind: CtrlN}, {Kind: Other}}
	got := keys(t, r, len(want))
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("key %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// Enter, ctrl+c and ctrl+d end half a rune or half an escape sequence: the
// half is dropped, and the control is the key. A byte that cannot go on a
// rune starts the next key.
func TestControlsEndAPartialKey(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []Key
	}{
		{"\xf0\x03", []Key{{Kind: CtrlC}}},
		{"\x1b[\x03", []Key{{Kind: CtrlC}}},
		{"\x1b[1;\r", []Key{{Kind: Enter}}},
		{"\xc3\r", []Key{{Kind: Enter}}},
		{"\xe2\x82\x04", []Key{{Kind: CtrlD}}},
		{"\xc3a", []Key{{Kind: Other}, {Kind: Rune, Rune: 'a'}}},
		{"\x1b\x03", []Key{{Kind: CtrlC}}},
		{"\x1b\x1b[A", []Key{{Kind: Esc}, {Kind: Up}}},
	} {
		src := newFake()
		r := New(src)
		src.write(c.in)
		got := keys(t, r, len(c.want))
		for i := range c.want {
			if got[i] != c.want[i] {
				t.Errorf("%q: key %d = %+v, want %+v", c.in, i, got[i], c.want[i])
			}
		}
	}
}

// A clock of the test's own, for the wait after esc. Only the first wait
// after arm can run out: the waits after it never do.
type clock struct {
	fire  chan time.Time
	armed bool
}

func (c *clock) arm() { c.armed = true; c.fire <- time.Now() }

func (c *clock) after(time.Duration) <-chan time.Time {
	if !c.armed {
		return nil
	}
	c.armed = false
	return c.fire
}

// A lone esc is esc when its wait runs out. The wait never cancels the
// reader: a byte that comes at the deadline, or after it, is read by the
// next key, and nothing fails.
func TestEscWaitNeverCancelsTheReader(t *testing.T) {
	src := newFake()
	r := New(src)
	clk := &clock{fire: make(chan time.Time, 1)}
	r.after = clk.after
	src.write("\x1b")
	clk.arm()
	if k := keys(t, r, 1); k[0].Kind != Esc {
		t.Fatalf("a lone esc = %+v", k[0])
	}
	src.write("[A")
	if k := keys(t, r, 2); k[0] != (Key{Kind: Rune, Rune: '['}) || k[1] != (Key{Kind: Rune, Rune: 'A'}) {
		t.Fatalf("after the wait: %+v", k)
	}
	// The byte and the deadline at once: either the wait or the byte wins,
	// and every byte is read in order, with no error.
	for range 50 {
		src.write("\x1b[B")
		clk.arm()
		k := keys(t, r, 1)
		switch k[0].Kind {
		case Down:
		case Esc:
			if rest := keys(t, r, 2); rest[0] != (Key{Kind: Rune, Rune: '['}) || rest[1] != (Key{Kind: Rune, Rune: 'B'}) {
				t.Fatalf("after esc: %+v", rest)
			}
		default:
			t.Fatalf("esc [ B at the deadline = %+v", k)
		}
		select {
		case <-clk.fire:
		default:
		}
	}
	if src.canceled {
		t.Error("a wait cancelled the reader")
	}
}

// A key read never reads past itself: two answers in one write are two
// keys apart, and the end of ctx leaves the read for the next call.
func TestReadsOnlyWhatItNeeds(t *testing.T) {
	src := newFake()
	r := New(src)
	src.write("y\rn\r")
	if k := keys(t, r, 2); k[1].Kind != Enter {
		t.Fatalf("first answer: %+v", k)
	}
	if n := len(src.bytes); n != 2 {
		t.Fatalf("%d bytes left after the first answer, want 2", n)
	}
	if k := keys(t, r, 2); k[0] != (Key{Kind: Rune, Rune: 'n'}) || k[1].Kind != Enter {
		t.Fatalf("second answer: %+v", k)
	}
	// Nothing is left: once the read waits, the context ends. The read
	// stays, and the end of the context neither cancels nor closes the
	// reader under it.
	src.mu.Lock()
	src.entered = make(chan struct{}, 1)
	src.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-src.entered
		cancel()
	}()
	if _, err := r.ReadKey(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("a context that ends while the read waits: %v", err)
	}
	if src.touched() {
		t.Fatal("the end of a context cancelled or closed the reader")
	}
}

// A key cut in two reads is one key, wherever the cut: a rune, and a
// sequence after the esc or after its CSI or SS3 prefix. The test's clock
// never runs out: the rest comes within each wait. A rest that comes late
// is TestADelayedSequenceStaysWhole's.
func TestASplitKeyIsOneKey(t *testing.T) {
	for _, c := range []struct {
		key  string
		want Key
	}{
		{"\x1b[1;5C", Key{Kind: Other}},
		{"\x1bOA", Key{Kind: Up}},
		{"\x1b[A", Key{Kind: Up}},
		{"𝄞", Key{Kind: Rune, Rune: '𝄞'}},
		{"é", Key{Kind: Rune, Rune: 'é'}},
	} {
		for cut := 1; cut < len(c.key); cut++ {
			src := newFake()
			src.entered = make(chan struct{}, 16)
			r := New(src)
			r.after = func(time.Duration) <-chan time.Time { return nil }
			r.now = newTimeline().now // time stands still
			got := make(chan Key, 1)
			go func() {
				k, err := r.ReadKey(context.Background())
				if err != nil {
					t.Error(err)
				}
				got <- k
			}()
			src.write(c.key[:cut])
			// The read after the first part has started, and waits: unless
			// the key has ended early.
			if !started(src, cut+1) {
				t.Errorf("%q cut at %d: the key ended before the rest came: %+v", c.key, cut, <-got)
				continue
			}
			src.write(c.key[cut:] + "y")
			if k := <-got; k != c.want {
				t.Errorf("%q cut at %d: %+v, want %+v", c.key, cut, k, c.want)
			}
			if k := keys(t, r, 1); k[0] != (Key{Kind: Rune, Rune: 'y'}) {
				t.Errorf("%q cut at %d: the key after it is %+v", c.key, cut, k[0])
			}
		}
	}
}

// timeline is a clock of the test's own. Its time moves only when the test
// says: set moves it, and fires every wait whose end has come.
type timeline struct {
	mu    sync.Mutex
	start time.Time
	at    time.Time
	waits []pending
}

type pending struct {
	end time.Time
	ch  chan time.Time
}

func newTimeline() *timeline {
	t0 := time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC)
	return &timeline{start: t0, at: t0}
}

func (c *timeline) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *timeline) after(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	c.mu.Lock()
	c.waits = append(c.waits, pending{c.at.Add(d), ch})
	c.mu.Unlock()
	return ch
}

// set moves the clock to d after its start.
func (c *timeline) set(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.start.Add(d)
	var left []pending
	for _, w := range c.waits {
		if !w.end.After(c.at) {
			w.ch <- c.at
		} else {
			left = append(left, w)
		}
	}
	c.waits = left
}

// onTimeline is a reader of a fake terminal, on a clock of the test's own,
// whose ReadKey runs in the background.
func onTimeline(t *testing.T) (*fake, *Reader, *timeline, func() chan Key) {
	t.Helper()
	src := newFake()
	src.entered = make(chan struct{}, 16)
	r := New(src)
	clk := newTimeline()
	r.after, r.now = clk.after, clk.now
	read := func() chan Key {
		got := make(chan Key, 1)
		go func() {
			k, err := r.ReadKey(context.Background())
			if err != nil {
				t.Error(err)
			}
			got <- k
		}()
		return got
	}
	return src, r, clk, read
}

// tracer is a terminal that gives one byte a read, and notes the
// goroutine and the buffer of each read.
type tracer struct {
	bytes      chan byte
	mu         sync.Mutex
	goroutines map[string]bool
	buffers    map[*byte]bool
}

func (s *tracer) Read(p []byte) (int, error) {
	b := <-s.bytes
	stack := make([]byte, 64)
	stack = stack[:runtime.Stack(stack, false)] // "goroutine 7 [running]: ..."
	s.mu.Lock()
	s.goroutines[strings.Fields(string(stack))[1]] = true
	s.buffers[&p[0]] = true
	s.mu.Unlock()
	p[0] = b
	return 1, nil
}

func (*tracer) Cancel() bool { return false }
func (*tracer) Close() error { return nil }

// One goroutine of the Reader makes every read, into one buffer: the
// reads of keys a byte at a time, and the reads of a paste in blocks. A
// paste of a thousand reads starts no thousand goroutines, and makes no
// thousand buffers.
func TestOneGoroutineAndOneBufferReadEverything(t *testing.T) {
	src := &tracer{bytes: make(chan byte, 256), goroutines: map[string]bool{}, buffers: map[*byte]bool{}}
	r := New(src)
	keys := strings.Repeat("ab", 20) + "\x1b[200~a paste of a byte a read\x1b[201~"
	for _, b := range []byte(keys) {
		src.bytes <- b
	}
	for range 41 {
		if _, err := r.ReadKey(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	src.mu.Lock()
	defer src.mu.Unlock()
	if len(src.goroutines) != 1 || len(src.buffers) != 1 {
		t.Errorf("%d reads came from %d goroutines, into %d buffers, want one of each", len(keys), len(src.goroutines), len(src.buffers))
	}
}

// clocked is a terminal that gives one byte a read, and moves the clock
// past the sequence's deadline as it gives jump.
type clocked struct {
	bytes chan byte
	jump  byte
	now   atomic.Int64
}

func (c *clocked) Read(p []byte) (int, error) {
	b := <-c.bytes
	if b == c.jump {
		c.now.Add(int64(2 * SeqWait))
	}
	p[0] = b
	return 1, nil
}

func (*clocked) Cancel() bool { return false }
func (*clocked) Close() error { return nil }

// A sequence whose deadline passes while one of its bytes comes ends at
// once, with that byte: the next byte is a key of its own, the "y" of a
// y/N question, and not the end of the sequence. The waits never run out:
// only the clock that the deadline reads moves.
func TestASequencePastItsDeadlineEndsAtOnce(t *testing.T) {
	src := &clocked{bytes: make(chan byte, 16), jump: '1'}
	r := New(src)
	start := time.Unix(1000, 0)
	r.now = func() time.Time { return start.Add(time.Duration(src.now.Load())) }
	r.after = func(time.Duration) <-chan time.Time { return nil }
	got := make(chan Key, 4)
	go func() {
		for range 2 {
			k, err := r.ReadKey(context.Background())
			if err != nil {
				return
			}
			got <- k
		}
	}()
	for _, b := range []byte("\x1b[1y") {
		src.bytes <- b
	}
	if k := first(t, got, "ESC [ 1, then the deadline"); k.Kind != Other {
		t.Errorf("ESC [ 1 past its deadline: %+v", k)
	}
	if k := first(t, got, "the key after it"); k != (Key{Kind: Rune, Rune: 'y'}) {
		t.Errorf("the key after a sequence past its deadline: %+v", k)
	}
}

// Once ESC [ has come, the rest of the sequence has SeqWait in all, a
// second, on one deadline. A at 0.1 s, after the esc wait would have run
// out, and at 0.9 s gives up, not esc and "[A". At 1.1 s the prefix has
// been dropped at 1 s, and the keys after it are themselves: "y" and
// Enter, as at a y/N question. A rest whose bytes come at 0.4 s, 0.8 s and
// 1.2 s is dropped at 1 s too: no byte gets a second of its own. A bare
// esc is esc once its own wait runs out.
func TestADelayedSequenceStaysWhole(t *testing.T) {
	for _, c := range []struct {
		at time.Duration
		up bool
	}{
		{100 * time.Millisecond, true},
		{900 * time.Millisecond, true},
		{1100 * time.Millisecond, false},
	} {
		src, r, clk, read := onTimeline(t)
		src.write("\x1b[")
		got := read()
		if !started(src, 3) {
			t.Fatalf("%s: the read after [ never started", c.at)
		}
		clk.set(c.at)
		if c.up {
			src.write("A")
			if k := first(t, got, c.at.String()); k.Kind != Up {
				t.Errorf("ESC [, then A at %s: %+v, want up", c.at, k)
			}
			continue
		}
		if k := first(t, got, c.at.String()); k.Kind != Other {
			t.Fatalf("ESC [, then nothing until %s: %+v, want the prefix dropped", c.at, k)
		}
		src.write("y\r")
		if k := keys(t, r, 2); k[0] != (Key{Kind: Rune, Rune: 'y'}) || k[1].Kind != Enter {
			t.Errorf("y and Enter after a dropped prefix: %+v", k)
		}
	}

	src, r, clk, read := onTimeline(t)
	src.write("\x1b[")
	got := read()
	for i, part := range []struct {
		at   time.Duration
		byte string
	}{{400 * time.Millisecond, "1"}, {800 * time.Millisecond, ";"}} {
		// ESC and [ have been read, and then each byte before this one.
		if !started(src, []int{3, 1}[i]) {
			t.Fatalf("the read before %q never started", part.byte)
		}
		clk.set(part.at)
		src.write(part.byte)
	}
	if !started(src, 1) {
		t.Fatal("the read after ; never started")
	}
	clk.set(1200 * time.Millisecond)
	if k := first(t, got, "a rest across the deadline"); k.Kind != Other {
		t.Fatalf("ESC [ 1 ; and then nothing until 1.2 s: %+v, want the prefix dropped", k)
	}
	src.write("y\r")
	if k := keys(t, r, 2); k[0] != (Key{Kind: Rune, Rune: 'y'}) || k[1].Kind != Enter {
		t.Errorf("y and Enter after a rest across the deadline: %+v", k)
	}

	src, _, clk, read = onTimeline(t)
	src.write("\x1b")
	got = read()
	if !started(src, 2) {
		t.Fatal("the read after the esc never started")
	}
	clk.set(EscWait)
	if k := first(t, got, "a bare esc"); k.Kind != Esc {
		t.Fatalf("a bare esc: the key is %+v, want esc", k)
	}
}
