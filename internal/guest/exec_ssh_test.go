//go:build unix

package guest

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestServeSSHExecOverlaysArgsEnvAndProtectsBrandPrefix(t *testing.T) {
	workDir := t.TempDir()
	runDir := t.TempDir()
	sup, ctl, _, _, cleanup := startTestGuestRunner(t, runDir)
	defer cleanup()
	if ctl == nil {
		t.Fatal("missing ctl stream")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	idKey := brand.Env("SESSION")
	st, err := sup.Open(ctx, link.KindExec, ExecHeader{
		ID:      "ssh-env-1",
		Session: "",
		Mode:    "ssh",
		SSH: &api.SSHExecArgs{
			Command: `printf '%s|%s|%s' "$EXPOSED_TOK" "$EXTRA_VAR" "$` + idKey + `"`,
			Env: map[string]string{
				"EXPOSED_TOK": "exp-val-99",
				"EXTRA_VAR":   "hello",
				idKey:         "spoofed",
			},
		},
	})
	if err != nil {
		t.Fatalf("open ssh exec stream: %v", err)
	}
	defer st.Close()
	_ = workDir

	r := bufio.NewReader(st)
	f, err := proto.Read(r)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil || !resp.OK {
		t.Fatalf("ssh exec start resp = (%+v, %v), want OK", resp, err)
	}
	var stdout strings.Builder
	var ended proto.Ended
	for {
		fr, ferr := proto.Read(r)
		if ferr != nil {
			if errors.Is(ferr, io.EOF) {
				break
			}
			t.Fatalf("read frame: %v", ferr)
		}
		switch fr.Type {
		case proto.TOutput:
			if len(fr.Payload) > 1 && fr.Payload[0] == host.SSHStreamStdout {
				stdout.Write(fr.Payload[1:])
			}
		case proto.TEnded:
			_ = json.Unmarshal(fr.Payload, &ended)
			goto done
		default:
		}
	}
done:
	if ended.ExitCode != 0 {
		t.Fatalf("exit code = %d, want 0", ended.ExitCode)
	}
	want := "exp-val-99|hello|"
	if stdout.String() != want {
		t.Fatalf("stdout = %q, want %q", stdout.String(), want)
	}
}

func TestStartSSHExecHookUsesRebuiltCommandAfterCgroupFallback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux CLONE_INTO_CGROUP fallback")
	}
	tmp := t.TempDir()
	cgDir := filepath.Join(tmp, "cgroup-agent")
	if err := os.MkdirAll(cgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	procsPath := filepath.Join(cgDir, "cgroup.procs")
	if err := os.WriteFile(procsPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	r := &runner{
		opts: RunOptions{
			MicroVM:        true,
			AgentCgroupDir: cgDir,
		},
		managed: map[int]struct{}{},
	}

	buildCmd := func(useCgroup bool) *exec.Cmd {
		c := exec.CommandContext(t.Context(), "/bin/sh", "-c", "sleep 30")
		setExecSysProcAttr(c)
		if useCgroup {
			setCmdCgroupFD(c, 99999)
		}
		return c
	}

	// 1. Successful fallback rebuild clears UseCgroupFD: startSSHExecHook must
	// inspect the replacement command and place its PID into cgroup.procs.
	cmd := buildCmd(true)
	var startedPID int
	err := r.startSSHExecHook(
		func() *exec.Cmd { return cmd },
		func() (int, error) {
			// Simulate RebuildNoCgroup replacing cmd before starting.
			cmd = buildCmd(false)
			if err := cmd.Start(); err != nil {
				return 0, err
			}
			startedPID = cmd.Process.Pid
			return startedPID, nil
		},
		func() {},
	)
	if err != nil {
		t.Fatalf("startSSHExecHook fallback: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		r.untrackManagedPID(startedPID, true)
	})
	rawProcs, err := os.ReadFile(procsPath)
	if err != nil {
		t.Fatalf("read cgroup.procs: %v", err)
	}
	if got := strings.TrimSpace(string(rawProcs)); got != strconv.Itoa(startedPID) {
		t.Fatalf("cgroup.procs = %q, want rebuilt pid %d", got, startedPID)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	r.untrackManagedPID(startedPID, true)

	// 2. When fallback placement fails after RebuildNoCgroup, startSSHExecHook
	// must kill, reap and untrack the replacement command rather than waiting on
	// the unstarted original command.
	r.opts.AgentCgroupDir = filepath.Join(tmp, "missing-cgroup")
	cmd2 := buildCmd(true)
	var failedPID int
	err = r.startSSHExecHook(
		func() *exec.Cmd { return cmd2 },
		func() (int, error) {
			cmd2 = buildCmd(false)
			if err := cmd2.Start(); err != nil {
				return 0, err
			}
			failedPID = cmd2.Process.Pid
			return failedPID, nil
		},
		func() {},
	)
	if err == nil {
		t.Fatal("startSSHExecHook unexpectedly succeeded with missing cgroup dir")
	}
	if cmd2.ProcessState == nil {
		t.Fatal("replacement command was not reaped after fallback placement failure")
	}
	r.mu.Lock()
	_, stillManaged := r.managed[failedPID]
	r.mu.Unlock()
	if stillManaged {
		t.Fatalf("failed fallback pid %d remained tracked in r.managed", failedPID)
	}
}
