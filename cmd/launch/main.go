// Command launch is the optional root-owned slot launcher (isolation spec
// 14.4.6, 14.9.2, 21.9, decision 0043). Invoked via a single argument-less
// sudoers rule, it reads one bounded JSON request on stdin (at most 64 KiB)
// followed by any declared payload bytes, and writes one JSON response line.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/release"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/version"
)

// Config parameterises the launcher's runtime identity, state root and host OS
// operations so unit tests can exercise every path without root privileges.
type Config struct {
	CurrentVersion string
	Arch           string
	TargetPath     string
	SelfPath       string
	Signers        string
	Namespace      string

	BaseDir      string
	SlotCount    int
	SlotPrefix   string
	CallerUID    int
	CallerGID    int
	PruneGrace   time.Duration
	LockTimeout  time.Duration
	InputTimeout time.Duration
	CopyTimeout  time.Duration
	MaxCopyBytes int64
	Now          func() time.Time
	Ops          runtimeOps
}

const (
	defaultLockTimeout  = 30 * time.Second
	defaultInputTimeout = 5 * time.Minute
	defaultCopyTimeout  = 10 * time.Minute
)

var errInputReadTimedOut = errors.New("input read timed out")

func defaultConfig() Config {
	selfPath := ""
	if runtime.GOOS == "linux" {
		selfPath = "/proc/self/exe"
	}
	return Config{
		CurrentVersion: version.Version,
		Arch:           runtime.GOARCH,
		TargetPath:     launch.InstallPath(),
		SelfPath:       selfPath,
		Signers:        release.Signers,
		Namespace:      launch.Namespace(),
		BaseDir:        launch.SlotStateBaseDir(),
		SlotCount:      launch.SlotCount,
		SlotPrefix:     launch.SlotAccountPrefix(),
		PruneGrace:     time.Hour,
		LockTimeout:    defaultLockTimeout,
		Now:            time.Now,
		Ops:            defaultRuntimeOps(),
	}
}

func (c Config) baseDir() string {
	if c.BaseDir != "" {
		return c.BaseDir
	}
	return launch.SlotStateBaseDir()
}

func (c Config) storeDir() string    { return filepath.Join(c.baseDir(), "store") }
func (c Config) slotsDir() string    { return filepath.Join(c.baseDir(), "slots") }
func (c Config) sessionsDir() string { return filepath.Join(c.baseDir(), "sessions") }
func (c Config) vmsDir() string      { return filepath.Join(c.baseDir(), "vms") }

func (c Config) slotCount() int {
	if c.SlotCount > 0 {
		return c.SlotCount
	}
	return launch.SlotCount
}

func (c Config) slotName(idx int) string {
	prefix := c.SlotPrefix
	if prefix == "" {
		prefix = launch.SlotAccountPrefix()
	}
	return fmt.Sprintf("%s%02d", prefix, idx)
}

func (c Config) pruneGrace() time.Duration {
	if c.PruneGrace > 0 {
		return c.PruneGrace
	}
	return time.Hour
}

func (c Config) lockTimeout() time.Duration {
	if c.LockTimeout > 0 {
		return c.LockTimeout
	}
	return defaultLockTimeout
}

func (c Config) inputTimeout() time.Duration {
	if c.InputTimeout > 0 {
		return c.InputTimeout
	}
	return defaultInputTimeout
}

func (c Config) copyTimeout() time.Duration {
	if c.CopyTimeout > 0 {
		return c.CopyTimeout
	}
	return defaultCopyTimeout
}

func (c Config) maxCopyBytes() int64 {
	if c.MaxCopyBytes > 0 {
		return c.MaxCopyBytes
	}
	return int64(maxDiskMaxGiB) << 30
}

func (c Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c Config) runtimeOps() runtimeOps {
	if c.Ops != nil {
		return c.Ops
	}
	return defaultRuntimeOps()
}

type response = launch.Response

func errResp(msg string) response {
	return response{OK: false, Error: msg}
}

func errCodeResp(code, msg string) response {
	return response{OK: false, Code: code, Error: msg}
}

func writeResponse(w io.Writer, resp response) {
	raw, err := json.Marshal(resp)
	if err != nil {
		_, _ = io.WriteString(w, "{\"ok\":false,\"error\":\"encode response failed\"}\n")
		return
	}
	raw = append(raw, '\n')
	_, _ = w.Write(raw)
}

func main() {
	version.Resolve()
	os.Exit(runMain(defaultConfig(), os.Args[1:], os.Stdin, os.Stdout))
}

func runMain(cfg Config, args []string, in io.Reader, out io.Writer) int {
	// Defence in depth matching the sudoers "" rule: accept zero arguments.
	if len(args) > 0 {
		writeResponse(out, errResp("launcher accepts no arguments"))
		return 1
	}
	resp := handleInput(cfg, in)
	writeResponse(out, resp)
	if !resp.OK {
		return 1
	}
	return 0
}

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

type closeWithErrorer interface {
	CloseWithError(error) error
}

// inputDeadlineReader enforces a per-read idle deadline on stdin so a stalled
// request line, payload or trailing EOF read cannot hold the root launcher and
// its staging files open indefinitely.
type inputDeadlineReader struct {
	r       io.Reader
	timeout time.Duration
	noSetDL bool
}

func newInputDeadlineReader(r io.Reader, timeout time.Duration) io.Reader {
	if timeout <= 0 {
		return r
	}
	return &inputDeadlineReader{r: r, timeout: timeout}
}

func (d *inputDeadlineReader) Read(p []byte) (int, error) {
	if rd, ok := d.r.(readDeadliner); ok && !d.noSetDL {
		if err := rd.SetReadDeadline(time.Now().Add(d.timeout)); err != nil {
			if errors.Is(err, os.ErrNoDeadline) {
				d.noSetDL = true
			} else {
				return 0, fmt.Errorf("set input read deadline: %w", err)
			}
		} else {
			return readWithDeadlineError(d.r, p)
		}
	}

	if f, ok := d.r.(*os.File); ok {
		if supported, err := waitFileReadable(f, d.timeout); supported {
			if err != nil {
				return 0, err
			}
			return readPlainInput(f, p)
		}
	}

	var timedOut atomic.Bool
	var timer *time.Timer
	switch c := d.r.(type) {
	case closeWithErrorer:
		timer = time.AfterFunc(d.timeout, func() {
			timedOut.Store(true)
			_ = c.CloseWithError(errInputReadTimedOut)
		})
	case io.Closer:
		timer = time.AfterFunc(d.timeout, func() {
			timedOut.Store(true)
			_ = c.Close()
		})
	}
	n, err := d.r.Read(p)
	if timer != nil {
		timer.Stop()
	}
	if err == nil {
		return n, nil
	}
	if errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	if timedOut.Load() {
		return n, errInputReadTimedOut
	}
	return n, fmt.Errorf("read input: %w", err)
}

func readWithDeadlineError(r io.Reader, p []byte) (int, error) {
	n, err := r.Read(p)
	if err == nil {
		return n, nil
	}
	if errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return n, errInputReadTimedOut
	}
	return n, fmt.Errorf("read input: %w", err)
}

func readPlainInput(r io.Reader, p []byte) (int, error) {
	n, err := r.Read(p)
	if err == nil {
		return n, nil
	}
	if errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	return n, fmt.Errorf("read input: %w", err)
}

func handleInput(cfg Config, in io.Reader) response {
	br := bufio.NewReaderSize(newInputDeadlineReader(in, cfg.inputTimeout()), maxRequestBytes+1)
	line, err := readRequestLine(br)
	if err != nil {
		return errResp(err.Error())
	}
	req, err := parseRequest(line)
	if err != nil {
		return errResp(err.Error())
	}
	switch req.Op {
	case opUpdate:
		return handleUpdate(cfg, br, req.Update)
	case opStore:
		return handleStore(cfg, br, req.Store)
	case opPrepare:
		return handlePrepare(cfg, req.Prepare)
	case opStart:
		return handleStart(cfg, req.Start)
	case opKill:
		return handleKill(cfg, req.Kill)
	case opCopy:
		return handleCopy(cfg, req.Copy)
	case opDestroy:
		return handleDestroy(cfg, req.Destroy)
	case opPrune:
		return handlePrune(cfg, req.Prune)
	case opSlots:
		return handleSlots(cfg)
	default:
		return errResp("unknown op")
	}
}
