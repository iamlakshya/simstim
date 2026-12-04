package hosttest

import (
	"context"
	"errors"
	"io"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestTransportDropTimesOutOnStuckHelper(t *testing.T) {
	probe := &cleanupProbeTB{TB: t}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	t.Cleanup(func() {
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
	})
	stuck := &bridgeProc{in: inW, out: outR, done: make(chan struct{})}
	tr := &Transport{
		tb:          probe,
		dropTimeout: 40 * time.Millisecond,
		open:        map[*bridgeProc]bool{stuck: true},
	}

	start := time.Now()
	if n := tr.Drop(); n != 1 {
		t.Fatalf("Drop() = %d, want 1", n)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Drop() hung for %s despite 40ms dropTimeout", elapsed)
	}
	if len(probe.errs) != 1 || !strings.Contains(probe.errs[0], "Transport.Drop timed out") {
		t.Fatalf("probe.errs = %v, want Drop timeout error", probe.errs)
	}
}

func TestTransportRunKillsProcessGroupOnCancel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX process groups only")
	}
	tr := &Transport{}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	out, err := tr.Run(ctx, "sleep 30 & echo $!; sleep 30", nil)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("Run succeeded unexpectedly (out=%q)", out)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("Run blocked for %s after context cancel (grandchild held pipe open)", elapsed)
	}
	pidStr := strings.TrimSpace(string(out))
	if pid, perr := strconv.Atoi(pidStr); perr == nil && pid > 1 {
		WaitFor(t, 2*time.Second, "grandchild exit", func() bool {
			return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
		})
	}
}

func TestTransportRunEnforcesStdoutAndStderrCaps(t *testing.T) {
	tr := &Transport{maxRunOutputBytes: 1024}

	t.Run("stdout_cap", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := tr.Run(ctx, "yes 0123456789abcdef", nil)
		if err == nil || !strings.Contains(err.Error(), "stdout exceeded 1024-byte limit") {
			t.Fatalf("Run(stdout overflow) err = %v, want stdout limit error", err)
		}
		if len(out) > 1024 {
			t.Fatalf("len(out) = %d, want <= 1024", len(out))
		}
	})

	t.Run("stderr_cap", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := tr.Run(ctx, "yes 0123456789abcdef >&2", nil)
		if err == nil || !strings.Contains(err.Error(), "stderr exceeded 1024-byte limit") {
			t.Fatalf("Run(stderr overflow) err = %v, want stderr limit error", err)
		}
	})
}
