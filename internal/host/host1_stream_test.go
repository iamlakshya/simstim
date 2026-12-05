package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestBridgeStdioConnCloseUnblocksLinkSession(t *testing.T) {
	// 1. net.Pipe: link.Session.Close() must not hang when peer stays open & silent.
	cliConn, srvConn := net.Pipe()
	defer cliConn.Close()
	conn := newBridgeStdioConn(srvConn, bufio.NewReader(srvConn), srvConn)
	sess := link.New(conn, link.Supervisor, link.Options{
		Opener:               link.BridgeOpener(),
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	closed := make(chan error, 1)
	go func() {
		closed <- sess.Close()
	}()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("sess.Close() = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("link.Session.Close() hung on bridgeStdioConn while peer stayed open")
	}

	// 2. Separate io.Pipe reader/writer: Close interrupts both directions and returns net.ErrClosed.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	defer inW.Close()
	defer outR.Close()
	pconn := newBridgeStdioConn(inR, bufio.NewReader(inR), outW)

	readErr := make(chan error, 1)
	writeErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 8)
		_, err := pconn.Read(buf)
		readErr <- err
	}()
	go func() {
		_, err := pconn.Write([]byte("blocked"))
		writeErr <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := pconn.Close(); err != nil {
		t.Fatalf("pconn.Close() = %v", err)
	}
	for name, ch := range map[string]chan error{"Read": readErr, "Write": writeErr} {
		select {
		case err := <-ch:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("%s after Close = %v, want net.ErrClosed", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s did not unblock after bridgeStdioConn.Close()", name)
		}
	}
}

func TestReadPolicyLogEntriesBoundedTailAndOversizedLines(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	var b bytes.Buffer
	now := time.Now().UTC()
	// Write > maxPolicyLogFileBytes of old entries before the tail window.
	pad := strings.Repeat("p", 4000)
	for i := range 1200 {
		line, _ := json.Marshal(api.PolicyLogEntry{
			Time:   now.Add(-time.Hour).Format(time.RFC3339),
			Event:  "egress_allowed",
			Detail: fmt.Sprintf("old-%d-%s", i, pad),
		})
		b.Write(line)
		b.WriteByte('\n')
	}
	// Write one oversized line (> maxPolicyLogLineBytes) inside the tail window.
	b.WriteString(`{"event":"egress_allowed","detail":"`)
	b.WriteString(strings.Repeat("x", maxPolicyLogLineBytes+4096))
	b.WriteString("\"}\n")
	// Write three fresh valid entries after the oversized line.
	for i := range 3 {
		line, _ := json.Marshal(api.PolicyLogEntry{
			Time:   now.Add(time.Duration(i) * time.Second).Format(time.RFC3339),
			Event:  "egress_denied",
			Detail: fmt.Sprintf("fresh-%d", i),
		})
		b.Write(line)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(logPath, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	entries, off, ino, err := readPolicyLogEntries(logPath, "", time.Time{}, 2)
	if err != nil {
		t.Fatalf("readPolicyLogEntries: %v", err)
	}
	if off != int64(b.Len()) || ino == 0 {
		t.Fatalf("offset=%d want %d, inode=%d", off, b.Len(), ino)
	}
	if len(entries) != 2 || entries[0].Detail != "fresh-1" || entries[1].Detail != "fresh-2" {
		t.Fatalf("entries = %+v, want [fresh-1, fresh-2]", entries)
	}
}

func TestBoundedFileTailerHandlesOversizedLinesAndRotation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "stream.log")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tail := &boundedFileTailer{
		path:          p,
		maxChunkBytes: 4096,
		maxLineBytes:  64,
	}

	// Append first half of an oversized line (>64 bytes, no newline yet).
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(strings.Repeat("a", 80))
	_ = f.Close()

	var seen []string
	var oversizedCount int
	collect := func(line []byte, oversized bool, _ os.FileInfo) error {
		if oversized {
			oversizedCount++
			return nil
		}
		seen = append(seen, strings.TrimSpace(string(line)))
		return nil
	}
	if err := tail.drainAll(context.Background(), collect); err != nil {
		t.Fatal(err)
	}
	if len(tail.partial) != 0 || !tail.droppingOversized {
		t.Fatalf("expected bounded partial reset and droppingOversized=true; partial=%d dropping=%v", len(tail.partial), tail.droppingOversized)
	}

	// Finish the oversized line and append a normal line.
	f, err = os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("tail\nnormal-1\n")
	_ = f.Close()
	if err := tail.drainAll(context.Background(), collect); err != nil {
		t.Fatal(err)
	}
	if oversizedCount != 1 || len(seen) != 1 || seen[0] != "normal-1" {
		t.Fatalf("after finish: oversized=%d seen=%v, want oversized=1 seen=[normal-1]", oversizedCount, seen)
	}

	// Rotate file (new inode) with a fresh line.
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("rotated-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tail.drainAll(context.Background(), collect); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[1] != "rotated-1" {
		t.Fatalf("after rotation: seen=%v, want [normal-1, rotated-1]", seen)
	}
}

func TestReadWatchEventsSkipsOversizedLineAndPropagatesReadError(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	logPath := paths.EventsLog()
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatal(err)
	}
	ev1, _ := json.Marshal(api.WatchEvent{V: 1, Event: "start", Session: "ev234567"})
	ev2, _ := json.Marshal(api.WatchEvent{V: 1, Event: "stop", Session: "ev234567"})
	var buf bytes.Buffer
	buf.Write(ev1)
	buf.WriteByte('\n')
	buf.WriteString(`{"event":"huge","detail":"`)
	buf.WriteString(strings.Repeat("z", maxEventsReadBuffer+4096))
	buf.WriteString("\"}\n")
	buf.Write(ev2)
	buf.WriteByte('\n')
	if err := os.WriteFile(logPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	evs, err := ReadWatchEvents("ev234567", 10)
	if err != nil {
		t.Fatalf("ReadWatchEvents: %v", err)
	}
	if len(evs) != 2 || evs[0].Event != "start" || evs[1].Event != "stop" {
		t.Fatalf("ReadWatchEvents = %+v, want [start, stop] across oversized line", evs)
	}

	// Replace events.jsonl with a directory so diag.OpenPlain fails with non-ErrNotExist.
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(logPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadWatchEvents("", 10); err == nil {
		t.Fatal("ReadWatchEvents returned nil error when events.jsonl is a directory")
	}

	// serveEventsWatch (!Follow) must propagate the error as a structured proto.Response.
	var out bytes.Buffer
	b := &bridge{w: proto.NewWriter(&out)}
	args, _ := json.Marshal(api.EventsWatchArgs{Follow: false, Limit: 10})
	if exited := b.serveEventsWatch(context.Background(), proto.Request{ID: 42, Op: api.OpEventsWatch, Args: args}, bufio.NewReader(bytes.NewReader(nil)), &out); exited {
		t.Fatal("serveEventsWatch returned exit=true when ReadWatchEvents failed before stream upgrade")
	}
	f, err := proto.Read(bufio.NewReader(&out))
	if err != nil {
		t.Fatalf("read error reply: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.Error == nil || resp.Error.Code != "events_read" || resp.Error.Hint == "" {
		t.Fatalf("serveEventsWatch error reply = %+v, want events_read with hint", resp)
	}
}
