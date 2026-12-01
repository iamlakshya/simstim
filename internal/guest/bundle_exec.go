package guest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
)

const (
	defaultManagedGitStdoutLimit = 4 << 20
	maxManagedGitStderrBytes     = 64 << 10
)

var (
	// managedGitStdoutLimit caps buffered stdout from runManagedGit; overridable
	// in tests.
	managedGitStdoutLimit int64 = defaultManagedGitStdoutLimit

	errGitOutputLimit = errors.New("git output exceeded limit")
	errBundleTooBig   = errors.New("git bundle exceeded size limit")
)

type managedCmdStarter func(*exec.Cmd) (func(), error)

func (r *runner) startManagedCmd(cmd *exec.Cmd) (func(), error) {
	r.mu.Lock()
	err := cmd.Start()
	var pid int
	if err == nil && cmd.Process != nil {
		pid = cmd.Process.Pid
		r.managed[pid] = struct{}{}
	}
	r.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("start managed cmd: %w", err)
	}
	return func() {
		if pid > 0 {
			r.mu.Lock()
			delete(r.managed, pid)
			r.mu.Unlock()
		}
	}, nil
}

// findGuestGit is the single guest Git binary lookup shared across bundle
// packing, workspace seeding, fork ref renames and ref collection.
func findGuestGit() (string, error) {
	if p, err := exec.LookPath("git"); err == nil {
		return p, nil
	}
	for _, p := range []string{"/usr/bin/git", "/usr/local/bin/git", "/bin/git"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("git not found")
}

// cappedDiscardWriter retains at most limit bytes and discards the rest so a
// noisy child cannot OOM PID 1 or block on a full stderr pipe.
type cappedDiscardWriter struct {
	limit int
	buf   bytes.Buffer
}

func (w *cappedDiscardWriter) Write(p []byte) (int, error) {
	if rem := w.limit - w.buf.Len(); rem > 0 {
		n := min(rem, len(p))
		_, _ = w.buf.Write(p[:n])
	}
	return len(p), nil
}

func (w *cappedDiscardWriter) String() string { return w.buf.String() }

// limitedCancelWriter writes up to limit bytes to w, invoking onExceed and
// returning exceedErr as soon as an additional byte would cross limit.
type limitedCancelWriter struct {
	w         io.Writer
	limit     int64
	onExceed  func()
	exceedErr error

	mu       sync.Mutex
	written  int64
	exceeded bool
}

func (w *limitedCancelWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	if w.exceeded {
		w.mu.Unlock()
		return 0, w.exceedErr
	}
	if w.written+int64(len(p)) > w.limit {
		w.exceeded = true
		onExceed := w.onExceed
		w.mu.Unlock()
		if onExceed != nil {
			onExceed()
		}
		return 0, w.exceedErr
	}
	w.mu.Unlock()

	n, err := w.w.Write(p)
	w.mu.Lock()
	w.written += int64(n)
	w.mu.Unlock()
	if err != nil {
		return n, fmt.Errorf("write bounded output: %w", err)
	}
	return n, nil
}

func (w *limitedCancelWriter) isExceeded() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.exceeded
}

func (w *limitedCancelWriter) bytesWritten() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.written
}

// dirtyLineCounter counts non-blank lines from `git status --porcelain` in O(1)
// memory without buffering the repository's file list.
type dirtyLineCounter struct {
	lines       int
	lineHasData bool
}

func (c *dirtyLineCounter) Write(p []byte) (int, error) {
	for _, b := range p {
		switch b {
		case '\n':
			if c.lineHasData {
				c.lines++
				c.lineHasData = false
			}
		case ' ', '\t', '\r':
		default:
			c.lineHasData = true
		}
	}
	return len(p), nil
}

func (c *dirtyLineCounter) count() int {
	if c.lineHasData {
		return c.lines + 1
	}
	return c.lines
}

func (r *runner) buildManagedGitCmd(ctx context.Context, gitBin, dir string, env []string, cgFD int, args ...string) *exec.Cmd {
	full := append([]string{
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "safe.directory=*",
		"-C", dir,
	}, args...)
	cmd := exec.CommandContext(ctx, gitBin, full...)
	cmd.Env = env
	cmd.WaitDelay = 2 * time.Second
	setExecSysProcAttr(cmd)
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			killAgentGroup(cmd.Process.Pid)
			if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				return fmt.Errorf("kill managed git process: %w", err)
			}
		}
		return nil
	}
	if r.opts.MicroVM {
		setAgentExecCredential(cmd, r.agentGroups())
		if cgFD >= 0 {
			setCmdCgroupFD(cmd, cgFD)
		}
	}
	return cmd
}

// runManagedGitStream runs git inside the sandbox with hooks and fsmonitor
// disabled, dropping to the unprivileged agent account and cgroup in MicroVM
// mode, registering its PID in r.managed so the PID 1 orphan reaper never
// races with cmd.Wait, and streaming stdout directly into stdout while capping
// stderr diagnostics.
func (r *runner) runManagedGitStream(ctx context.Context, dir string, env []string, stdout io.Writer, args ...string) error {
	gitBin, err := findGuestGit()
	if err != nil {
		return fmt.Errorf("git %s: %w", args[0], err)
	}
	cgFD := -1
	closeCG := func() {}
	if r.opts.MicroVM {
		cgFD, closeCG = openAgentCgroupFD(r.agentCgroupDir())
	}
	defer closeCG()

	stderr := &cappedDiscardWriter{limit: maxManagedGitStderrBytes}
	makeCmd := func(fd int) *exec.Cmd {
		c := r.buildManagedGitCmd(ctx, gitBin, dir, env, fd, args...)
		c.Stdout = stdout
		c.Stderr = stderr
		return c
	}

	cmd := makeCmd(cgFD)
	r.mu.Lock()
	err = cmd.Start()
	if err != nil && hasCmdCgroupFD(cmd) && host.IsCgroupFDUnsupported(err) {
		closeCG()
		cmd = makeCmd(-1)
		err = cmd.Start()
	}
	var pid int
	if err == nil && cmd.Process != nil {
		pid = cmd.Process.Pid
		r.managed[pid] = struct{}{}
		if r.opts.MicroVM {
			placePIDInAgentCgroup(r.agentCgroupDir(), pid)
		}
	}
	r.mu.Unlock()
	if err != nil {
		return fmt.Errorf("git %s: %w", args[0], err)
	}
	waitErr := cmd.Wait()
	if pid > 0 {
		r.mu.Lock()
		delete(r.managed, pid)
		r.mu.Unlock()
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = waitErr.Error()
		}
		return errors.New("git " + args[0] + ": " + msg)
	}
	return nil
}

// runManagedGit runs git inside the sandbox with bounded stdout and stderr,
// agent privilege separation in MicroVM mode, and PID 1 reaper tracking.
func (r *runner) runManagedGit(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	gctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var stdout bytes.Buffer
	limit := managedGitStdoutLimit
	if limit <= 0 {
		limit = defaultManagedGitStdoutLimit
	}
	lw := &limitedCancelWriter{
		w:         &stdout,
		limit:     limit,
		onExceed:  cancel,
		exceedErr: errGitOutputLimit,
	}
	err := r.runManagedGitStream(gctx, dir, env, lw, args...)
	if lw.isExceeded() {
		return "", fmt.Errorf("git %s: output exceeded %s limit", args[0], formatBundleBytes(limit))
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(stdout.String()), nil
}

func writeBundleHeader(w io.Writer, hdr api.PullBundleHeader) bool {
	b, err := json.Marshal(hdr)
	if err != nil {
		return false
	}
	_, err = w.Write(append(b, '\n'))
	return err == nil
}

func writeBundleErr(w io.Writer, code, msg, hint string) {
	writeBundleHeader(w, api.PullBundleHeader{
		Error: &struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Hint    string `json:"hint,omitempty"`
		}{Code: code, Message: msg, Hint: hint},
	})
}

func isValidGitOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func formatBundleBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return strconv.FormatInt(n, 10) + " bytes"
	}
}
