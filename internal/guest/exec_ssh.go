package guest

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

// serveSSHExec runs an ssh-proxy command or ephemeral shell inside the sandbox
// over a link.KindExec stream using the session's workspace and guest
// environment (isolation spec 10.5, 17.7).
func (r *runner) serveSSHExec(ctx context.Context, st *link.Stream, hdr ExecHeader) {
	runExecCtx, releaseExec, ok := r.beginExec(ctx)
	if !ok {
		_ = st.CloseRefused()
		return
	}
	defer releaseExec()

	var args api.SSHExecArgs
	if hdr.SSH != nil {
		args = *hdr.SSH
	}
	workDir, env := r.sessionContext(hdr.Session)
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	if len(env) == 0 {
		env = os.Environ()
	}
	if args.Term != "" {
		env = withEnvVar(env, "TERM", args.Term)
	}

	execCtx, cancel := context.WithCancel(runExecCtx)
	defer cancel()
	stop := context.AfterFunc(runExecCtx, func() {
		cancel()
		_ = st.SetDeadline(time.Now())
		_ = st.Close()
	})
	defer stop()

	shell := guestExecShell(env)
	cgFD := -1
	closeCG := func() {}
	if r.opts.MicroVM {
		cgFD, closeCG = openAgentCgroupFD(r.agentCgroupDir())
	}
	defer closeCG()

	buildCmd := func(useCgroup bool) *exec.Cmd {
		var c *exec.Cmd
		if args.Command != "" {
			c = exec.CommandContext(execCtx, shell, "-c", args.Command)
		} else {
			c = exec.CommandContext(execCtx, shell)
		}
		c.Dir = workDir
		c.Env = env
		c.WaitDelay = 2 * time.Second
		if r.opts.MicroVM {
			setAgentExecCredential(c, r.agentGroups())
			if useCgroup {
				setCmdCgroupFD(c, cgFD)
			}
		}
		return c
	}
	cmd := buildCmd(true)

	hooks := host.ExecHooks{
		RebuildNoCgroup: func() *exec.Cmd { return buildCmd(false) },
		Start: func(start func() (int, error)) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.stopping {
				closeCG()
				return errors.New("the sandbox is shutting down")
			}
			pid, err := start()
			closeCG()
			if err != nil {
				return err
			}
			if pid > 0 {
				r.managed[pid] = struct{}{}
				r.recordExecPGIDLocked(pid)
				if r.opts.MicroVM {
					placePIDInAgentCgroup(r.agentCgroupDir(), pid)
				}
			}
			return nil
		},
		Reaped: func(pid int) {
			r.mu.Lock()
			delete(r.managed, pid)
			r.releaseExecPGIDLocked(pid)
			r.mu.Unlock()
		},
		AfterEnd: func() {
			_ = st.Close()
		},
	}

	_ = host.ServeSSHExecCmd(cmd, cancel, 1, args, st, bufio.NewReaderSize(st, 64<<10), proto.NewWriter(st), hooks)
}

func guestExecShell(env []string) string {
	for _, kv := range env {
		if val, ok := strings.CutPrefix(kv, "SHELL="); ok && val != "" {
			if fi, err := os.Stat(val); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
				return val
			}
		}
	}
	return "/bin/sh"
}
