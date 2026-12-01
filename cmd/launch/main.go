// Command launch is the optional root-owned slot launcher (isolation spec
// 14.4.6, 14.9.2, 21.9, decision 0043). Invoked via a single argument-less
// sudoers rule, it reads one bounded JSON request on stdin (at most 64 KiB)
// followed by any declared payload bytes, and writes one JSON response line.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/iamlakshya/simstim/internal/client/helpers"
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

	BaseDir     string
	SlotCount   int
	SlotPrefix  string
	CallerUID   int
	CallerGID   int
	PruneGrace  time.Duration
	LockTimeout time.Duration
	Now         func() time.Time
	Ops         runtimeOps
}

const defaultLockTimeout = 30 * time.Second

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
		Signers:        helpers.ReleaseSigners,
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

type response struct {
	OK      bool       `json:"ok"`
	Code    string     `json:"code,omitempty"`
	Error   string     `json:"error,omitempty"`
	Version string     `json:"version,omitempty"`
	SHA256  string     `json:"sha256,omitempty"`
	Slot    string     `json:"slot,omitempty"`
	PID     int        `json:"pid,omitempty"`
	VMsDir  string     `json:"vms_dir,omitempty"`
	Cgroup  string     `json:"cgroup,omitempty"`
	Slots   []SlotInfo `json:"slots,omitempty"`
	Removed int        `json:"removed,omitempty"`
}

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

func handleInput(cfg Config, in io.Reader) response {
	br := bufio.NewReaderSize(in, maxRequestBytes+1)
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
