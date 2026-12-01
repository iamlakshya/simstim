package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

// BenchmarkOutputThroughput passes framed TOutput bytes through a link socket
// pair and the supervisor's real pumpGuestToBridge relay (isolation spec 12).
// Each op transfers 1 MiB in 32 KiB output frames (as the holder writes them),
// so this measures 1 GiB on one core:
//
//	go test ./internal/supervisor -run '^$' -bench OutputThroughput -benchtime 1024x -cpu 1
//
// Spec 12 target: 100 MiB/s or more on one core.
func BenchmarkOutputThroughput(b *testing.B) {
	cSup, cGuest := socketPairTB(b)
	b.Cleanup(func() {
		_ = cSup.Close()
		_ = cGuest.Close()
	})
	supSess := link.New(cSup, link.Supervisor, link.Options{})
	guestSess := link.New(cGuest, link.Guest, link.Options{})
	b.Cleanup(func() {
		_ = supSess.Close()
		_ = guestSess.Close()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	b.Cleanup(cancel)

	stSup, err := supSess.Open(ctx, link.KindHolder, nil)
	if err != nil {
		b.Fatalf("open holder stream: %v", err)
	}
	stGuest, err := guestSess.Accept(ctx)
	if err != nil {
		b.Fatalf("accept holder stream: %v", err)
	}

	bSup, bClient := socketPairTB(b)
	b.Cleanup(func() {
		_ = bSup.Close()
		_ = bClient.Close()
	})

	sup := &Supervisor{log: slog.New(slog.DiscardHandler)}
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		defer bSup.Close()
		sup.pumpGuestToBridge(bufio.NewReaderSize(stSup, 64<<10), proto.NewWriter(bSup))
	}()

	type readRes struct {
		bytes int64
		err   error
	}
	readDone := make(chan readRes, 1)
	go func() {
		br := bufio.NewReaderSize(bClient, 64<<10)
		var got int64
		for {
			f, err := proto.Read(br)
			if err != nil {
				if errors.Is(err, io.EOF) {
					readDone <- readRes{bytes: got}
					return
				}
				readDone <- readRes{bytes: got, err: err}
				return
			}
			if f.Type != proto.TOutput {
				readDone <- readRes{bytes: got, err: io.ErrUnexpectedEOF}
				return
			}
			_, data, err := proto.DecodeOutput(f.Payload)
			if err != nil {
				readDone <- readRes{bytes: got, err: err}
				return
			}
			got += int64(len(data))
		}
	}()

	const frameBytes = 32 << 10
	const framesPerMiB = (1 << 20) / frameBytes
	payload := proto.EncodeOutput(0, make([]byte, frameBytes))
	gw := proto.NewWriter(stGuest)

	b.SetBytes(1 << 20)
	b.ReportAllocs()
	for b.Loop() {
		for range framesPerMiB {
			if err := gw.Write(proto.TOutput, payload); err != nil {
				b.Fatal(err)
			}
		}
	}
	_ = stGuest.CloseWrite()
	var res readRes
	select {
	case res = <-readDone:
	case <-ctx.Done():
		b.Fatalf("timed out waiting for bridge reader: %v", ctx.Err())
	}
	if res.err != nil {
		b.Fatalf("bridge reader: %v", res.err)
	}
	if want := int64(b.N) << 20; res.bytes != want {
		b.Fatalf("received %d output bytes, want %d", res.bytes, want)
	}
	_ = stGuest.Close()
	_ = stSup.Close()
	select {
	case <-pumpDone:
	case <-ctx.Done():
		b.Fatalf("timed out waiting for pumpGuestToBridge: %v", ctx.Err())
	}
}

func TestPumpGuestToBridgeThroughputSanity(t *testing.T) {
	cSup, cGuest := socketPairTB(t)
	defer cSup.Close()
	defer cGuest.Close()

	supSess := link.New(cSup, link.Supervisor, link.Options{})
	guestSess := link.New(cGuest, link.Guest, link.Options{})
	defer supSess.Close()
	defer guestSess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	stSup, err := supSess.Open(ctx, link.KindHolder, nil)
	if err != nil {
		t.Fatalf("open holder stream: %v", err)
	}
	stGuest, err := guestSess.Accept(ctx)
	if err != nil {
		t.Fatalf("accept holder stream: %v", err)
	}

	bSup, bClient := socketPairTB(t)
	defer bSup.Close()
	defer bClient.Close()

	sup := &Supervisor{log: slog.New(slog.DiscardHandler)}
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		defer bSup.Close()
		sup.pumpGuestToBridge(bufio.NewReaderSize(stSup, 64<<10), proto.NewWriter(bSup))
	}()

	const frameBytes = 32 << 10
	const wantFrames = 32 // 1 MiB
	readDone := make(chan int64, 1)
	go func() {
		br := bufio.NewReaderSize(bClient, 64<<10)
		var got int64
		for {
			f, err := proto.Read(br)
			if err != nil {
				readDone <- got
				return
			}
			_, data, err := proto.DecodeOutput(f.Payload)
			if err != nil {
				readDone <- -1
				return
			}
			got += int64(len(data))
		}
	}()

	payload := proto.EncodeOutput(0, bytes.Repeat([]byte("a"), frameBytes))
	gw := proto.NewWriter(stGuest)
	for range wantFrames {
		if err := gw.Write(proto.TOutput, payload); err != nil {
			t.Fatalf("write output frame: %v", err)
		}
	}
	_ = stGuest.CloseWrite()
	select {
	case got := <-readDone:
		if got != int64(wantFrames)*frameBytes {
			t.Fatalf("received %d bytes, want %d", got, int64(wantFrames)*frameBytes)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for bridge reader: %v", ctx.Err())
	}
	_ = stGuest.Close()
	_ = stSup.Close()
	select {
	case <-pumpDone:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for pumpGuestToBridge: %v", ctx.Err())
	}
}

type stubTimedSandbox struct{ bt microvm.BootTimings }

func (s stubTimedSandbox) Start(context.Context) (net.Conn, error)   { return nil, nil }
func (s stubTimedSandbox) Stop(context.Context, time.Duration) error { return nil }
func (s stubTimedSandbox) Kill() error                               { return nil }
func (s stubTimedSandbox) Wait() Exit                                { return Exit{} }
func (s stubTimedSandbox) Destroy() error                            { return nil }
func (s stubTimedSandbox) BootTimings() microvm.BootTimings          { return s.bt }

func TestLogBootTimingsIncludesMicroVMSteps(t *testing.T) {
	var buf bytes.Buffer
	sup := &Supervisor{
		log: slog.New(slog.NewTextHandler(&buf, nil)),
		sb: stubTimedSandbox{bt: microvm.BootTimings{
			VMMUp:     12 * time.Millisecond,
			GuestInit: 450 * time.Millisecond,
			Total:     462 * time.Millisecond,
		}},
	}
	t0 := time.Now().Add(-600 * time.Millisecond)
	tSB := t0.Add(462 * time.Millisecond)
	tCtl := tSB.Add(8 * time.Millisecond)
	sup.logBootTimings(t0, tSB, tCtl)

	got := buf.String()
	for _, want := range []string{
		"sandbox boot timings",
		"vmm_up_ms=12",
		"guest_init_ms=450",
		"sandbox_start_ms=462",
		"link_ctl_ms=8",
		"holder_ms=",
		"total_ms=",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("boot timing log missing %q:\n%s", want, got)
		}
	}
}

func socketPairTB(tb testing.TB) (net.Conn, net.Conn) {
	tb.Helper()
	if c1, c2, ok := unixSocketPair(); ok {
		return c1, c2
	}
	return net.Pipe()
}
