package guest

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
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
	defer clear(args.Env)
	workDir, env, err := r.sessionContext(hdr.Session)
	if err != nil {
		_ = proto.NewWriter(st).WriteJSON(proto.TResponse, proto.Response{
			ID:    1,
			OK:    false,
			Error: &proto.Error{Code: "not_found", Message: err.Error(), Hint: "Check the session ID with ls and try again."},
		})
		return
	}
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	if len(env) == 0 {
		env = os.Environ()
	}
	if len(args.Env) > 0 {
		keys := make([]string, 0, len(args.Env))
		for k := range args.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := args.Env[k]
			if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) || strings.HasPrefix(k, brand.EnvPrefix()) {
				continue
			}
			env = withEnvVar(env, k, v)
		}
		clear(args.Env)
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
		RebuildNoCgroup: func() *exec.Cmd {
			cmd = buildCmd(false)
			return cmd
		},
		Start: func(start func() (int, error)) error {
			r.mu.Lock()
			if r.stopping {
				r.mu.Unlock()
				closeCG()
				return errors.New("the sandbox is shutting down")
			}
			pid, err := start()
			closeCG()
			if err != nil {
				r.mu.Unlock()
				return err
			}
			var placeErr error
			if r.opts.MicroVM {
				if hasCmdCgroupFD(cmd) {
					setAgentOOMScoreAdj(pid)
				} else {
					placeErr = placePIDInAgentCgroup(r.agentCgroupDir(), pid)
				}
			}
			r.trackManagedPIDLocked(pid, placeErr == nil)
			if placeErr != nil && cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			r.mu.Unlock()
			if placeErr != nil {
				_ = cmd.Wait()
				r.untrackManagedPID(pid, false)
				return placeErr
			}
			return nil
		},
		Reaped: func(pid int) {
			r.untrackManagedPID(pid, true)
		},
		AfterEnd: func() {
			_ = st.Close()
		},
	}

	_ = host.ServeSSHExecCmd(cmd, cancel, 1, args, st, bufio.NewReaderSize(st, 64<<10), proto.NewWriter(st), hooks)
}

func guestExecShell(env []string) string {
	if val := envLookup(env, "SHELL"); val != "" {
		if fi, err := os.Stat(val); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return val
		}
	}
	return "/bin/sh"
}
