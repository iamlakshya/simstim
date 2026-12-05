package client

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/redact"
	"github.com/iamlakshya/simstim/internal/version"
)

// The client's debug mode (decision 0025). The flags --debug and
// --debug-file, or the variable diag.EnvFile, turn it on for the whole
// process: its records, its debug lines and, with the runtime category, its
// own profiles and flight recorder. Each connection it opens asks its
// bridge to record too. Even with debug off, a bounded in-memory ring keeps
// recent debug records so an unexpected failure (KindFailed) can print them.

// debugRun is the process's debug run, or nil while debug is off.
var debugRun atomic.Pointer[diag.Run]

// flightRing holds the client's recent debug records in memory so unexpected
// errors can print them without turning on file logging.
var (
	flightRing  = diag.NewRing(diag.DefaultRingCap)
	clientLines = diag.NewLinesWithRing(flightRing)
	clientLog   = slog.New(clientLines)
)

// debugFileMax is the size at which the client's debug file turns over.
// Tests lower it.
var debugFileMax int64 = diag.DefaultMax

// DebugDir is the laptop's debug folder: $XDG_STATE_HOME/<name>/debug, or
// ~/.local/state/<name>/debug.
func DebugDir() string { return filepath.Join(StateDir(), "debug") }

// DebugOptions turns on the client's debug.
type DebugOptions struct {
	// Cats are the categories to record.
	Cats diag.Cats
	// File is the debug file, or "" for a new one in DebugDir.
	File string
}

// StartDebug turns on the client's debug for the rest of the process, and
// returns the path of its debug file. StopDebug ends it.
func StartDebug(o DebugOptions) (string, error) {
	now := time.Now()
	dir := DebugDir()
	if err := diag.EnsureDir(dir); err != nil {
		return "", &UserError{Msg: "cannot make the debug folder: " + err.Error(), Hint: "Check that you can write " + dir + ".", Code: "debug_file"}
	}
	prefix := fmt.Sprintf("client-%s-%d", diag.TimeName(now), os.Getpid())
	path := o.File
	if path == "" {
		var err error
		path, err = diag.FreePath(dir, prefix, ".jsonl")
		if err != nil {
			return "", &UserError{Msg: "cannot choose a debug file: " + err.Error(), Hint: "Check that you can write " + dir + ".", Code: "debug_file"}
		}
	} else if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	run, err := diag.StartRun(o.Cats, diag.RunOptions{
		Path:    path,
		Max:     debugFileMax,
		Start:   diag.Record{Side: "client", Version: version.Version, Wall: now.UnixNano()},
		Runtime: diag.RuntimeOptions{Dir: dir, Max: diag.FolderMax, Prefix: prefix + "-", CPU: true, Flight: true},
		Lines:   clientLines,
	})
	if err != nil {
		return "", &UserError{Msg: "cannot write the debug file: " + err.Error(),
			Hint: "Pass --debug-file with a file you can write, or unset " + diag.EnvFile() + ".", Code: "debug_file"}
	}
	if filepath.Dir(path) != dir {
		noteOutside(dir, path)
	}
	debugRun.Store(run)
	run.Log.Debug("debug on", "cats", o.Cats.String(), "version", version.Version)
	return path, nil
}

const (
	maxOutsideListBytes        = 1 << 20 // 1 MiB cap for outside.txt
	maxDebugStderrLineBytes    = 16 << 10
	oversizedDebugStderrNotice = "[stderr line omitted: exceeds 16 KiB redaction limit]"
)

// noteOutside adds path to the list of debug files outside the debug
// folder, for the bundle, once.
func noteOutside(dir, path string) {
	list := filepath.Join(dir, diag.OutsideList)
	unlock, err := lockFileStorePath(list, 2*time.Second)
	if err != nil {
		return
	}
	defer unlock()

	old, err := readBoundedRegularFile(list, maxOutsideListBytes)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return
	}
	if slices.Contains(strings.Split(string(old), "\n"), path) {
		return
	}
	if int64(len(old))+int64(len(path))+1 > maxOutsideListBytes {
		return
	}
	f, err := os.OpenFile(list, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintln(f, path)
}

// StopDebug ends the client's debug: it writes the run's profiles and
// closes its file. When a write failed, as on a full disk, it says so on
// w, so that a file cut short does not pass unseen.
func StopDebug(w io.Writer) {
	run := debugRun.Swap(nil)
	if run == nil {
		return
	}
	if err := run.Stop("exit"); err != nil {
		fmt.Fprintf(w, "Warning: the debug file %s is not complete: %v\nTry: make room on its disk, or pass --debug-file with a file on another disk.\n",
			run.File.Path(), err)
	}
}

// DebugLog is the logger of the client's debug lines. Lines always go to the
// in-memory flight recorder ring, and also to the debug file while debug is on.
func DebugLog() *slog.Logger {
	if r := debugRun.Load(); r != nil {
		return r.Log
	}
	return clientLog
}

// RecordFlight appends r to the client's in-memory flight recorder ring. It
// never writes to disk and never blocks.
func RecordFlight(r diag.Record) { flightRing.Add(r) }

// FlightRecords returns up to limit recent records held in memory, oldest first.
func FlightRecords(limit int) []diag.Record { return flightRing.Last(limit) }

// ResetFlightRecorder clears all records from the client's in-memory ring.
func ResetFlightRecorder() { flightRing.Reset() }

func recordDialFlight(host string, dur time.Duration, err error) {
	rec := diag.Record{Cat: diag.CatNet, Ev: "dial", Text: "host=" + host, Dur: int64(dur)}
	if err != nil {
		rec.Reason = flightErrReason(err)
	}
	flightRing.Add(rec)
}

func recordCallFlight(op string, dur time.Duration, err error) {
	rec := diag.Record{Cat: diag.CatNet, Ev: "request", Op: op, Dur: int64(dur)}
	if err != nil {
		rec.Reason = flightErrReason(err)
	}
	flightRing.Add(rec)
}

func flightErrReason(err error) string {
	var ue *UserError
	if errors.As(err, &ue) {
		if ue.Code != "" {
			return ue.Code + ": " + ue.Msg
		}
		return ue.Msg
	}
	return err.Error()
}

// DebugOn reports whether the client records the category name.
func DebugOn(name string) bool { return debugRun.Load().On(name) }

// DebugFile is the client's debug file while debug is on, or nil.
func DebugFile() *diag.File {
	if r := debugRun.Load(); r != nil {
		return r.File
	}
	return nil
}

// debugRuntime is the runtime category's work in the client, or nil.
func debugRuntime() *diag.Runtime { return debugRun.Load().Runtime() }

// startBridgeDebug asks the bridge of a new connection to record its side,
// when the client's debug has a category that a bridge records. It does
// not wait for the answer, which may come after the dial's ctx ends, and
// its goroutine is bound to ctx (the connection's lifetime) and joined by
// Conn.Close.
func (c *Conn) startBridgeDebug(ctx context.Context) {
	run := debugRun.Load()
	if run == nil {
		return
	}
	run.Log.Debug("connected", diag.CatKey, diag.CatNet, "host", c.Host.Name, "features", len(c.Features))
	cats := run.Cats() & diag.BridgeCats
	if cats == 0 || !c.HasFeature(api.FeatureDebug) {
		return
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		var st api.DebugState
		if err := c.Call(callCtx, api.OpDebugStart, api.DebugStartArgs{Categories: cats.List()}, &st); err != nil {
			run.Log.Debug("the bridge's debug did not start", diag.CatKey, diag.CatNet, "err", err)
			return
		}
		run.Log.Debug("the bridge's debug started", diag.CatKey, diag.CatNet, "file", st.File)
	}()
}

// stderrLines is where the stderr of a transport's command goes, with the
// net category on: each line becomes a debug line. It holds ssh's own
// errors. Without the category, it is nil.
func stderrLines() io.Writer {
	if !DebugOn(diag.CatNet) {
		return nil
	}
	return &lineLogger{}
}

// lineLogger writes each line written to it as a debug line, redacting
// well-known credential token shapes before logging and omitting oversized
// lines (> maxDebugStderrLineBytes) instead of slicing across a secret.
type lineLogger struct {
	mu        sync.Mutex
	buf       []byte
	truncated bool
}

func (l *lineLogger) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	total := len(p)
	for len(p) > 0 {
		nl := bytes.IndexByte(p, '\n')
		if nl < 0 {
			l.appendCapped(p)
			break
		}
		l.appendCapped(p[:nl])
		l.flushLine()
		p = p[nl+1:]
	}
	return total, nil
}

func (l *lineLogger) appendCapped(seg []byte) {
	if l.truncated {
		return
	}
	if len(seg) > maxDebugStderrLineBytes-len(l.buf) {
		// Discard oversized logical lines instead of retaining a prefix that
		// could slice across a secret and defeat redaction.
		l.truncated = true
		l.buf = l.buf[:0]
		return
	}
	l.buf = append(l.buf, seg...)
}

func (l *lineLogger) flushLine() {
	truncated := l.truncated
	if truncated {
		l.buf = l.buf[:0]
		l.truncated = false
		DebugLog().Debug("stderr", diag.CatKey, diag.CatNet, "truncated", true, "line", oversizedDebugStderrNotice)
		return
	}
	raw := bytes.TrimRight(l.buf, "\r")
	if len(raw) == 0 {
		l.buf = l.buf[:0]
		return
	}
	redacted, _ := redact.TokenShapes(redact.StripANSI(raw))
	line := api.CleanText(string(redacted), len(redacted))
	l.buf = l.buf[:0]
	if line != "" {
		DebugLog().Debug("stderr", diag.CatKey, diag.CatNet, "line", line)
	}
}

// masterState records whether the master of the host's shared SSH
// connection runs, from `ssh -O check`, with the net category on. It
// records only yes or no, and the master's process ID.
func (s *SSH) masterState(ctx context.Context, when string) {
	f := DebugFile()
	if f == nil || !DebugOn(diag.CatNet) || !controlMaster || s.Host.SSH == "" {
		return
	}
	running, pid := s.CheckMaster(ctx)
	f.Add(diag.Record{T: diag.Now(), Cat: diag.CatNet, Ev: "master", Reason: when, Running: &running, PID: pid})
}

// parseMaster reads the answer of `ssh -O check`: "Master running (pid=1234)".
func parseMaster(out string) (running bool, pid int) {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "Master running (pid="); ok {
			_, _ = fmt.Sscanf(rest, "%d)", &pid)
			return true, pid
		}
	}
	return false, 0
}
