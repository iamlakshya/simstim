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
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func findBundleGit() (string, error) {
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

// runManagedGit runs git inside the sandbox with hooks and fsmonitor disabled,
// registering its PID in r.managed so the PID 1 orphan reaper never races with
// cmd.Wait.
func (r *runner) runManagedGit(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	gitBin, err := findBundleGit()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	full := append([]string{
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "safe.directory=*",
		"-C", dir,
	}, args...)
	cmd := exec.CommandContext(ctx, gitBin, full...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 2 * time.Second

	r.mu.Lock()
	err = cmd.Start()
	var pid int
	if err == nil && cmd.Process != nil {
		pid = cmd.Process.Pid
		r.managed[pid] = struct{}{}
	}
	r.mu.Unlock()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", args[0], err)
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
		return "", errors.New("git " + args[0] + ": " + msg)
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
