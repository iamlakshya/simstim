package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

var nonTTYExecPlaceholderArgv = []string{"/bin/sh", "-c", "exec sleep 86400"}

func applyNonTTYExecPlaceholderReq(req *engine.StartSessionRequest) {
	req.InitialArgv = append([]string(nil), nonTTYExecPlaceholderArgv...)
	req.RemoveOnExit = false
	req.RemoveWaitAttach = false
}

func applyNonTTYExecPlaceholderArgs(a *client.NewArgs) {
	a.InitialArgv = append([]string(nil), nonTTYExecPlaceholderArgv...)
	a.RemoveOnExit = false
	a.RemoveWaitAttach = false
}

func joinShellCommand(argv []string) string {
	quoted := make([]string, len(argv))
	for i, w := range argv {
		quoted[i] = client.ShellQuote(w)
	}
	return strings.Join(quoted, " ")
}

type nonTTYExecRunner func(ctx context.Context, h client.Host, s *client.Session, command string, env map[string]string, stdin io.Reader, stdout, stderr io.Writer) (int, error)

type nonTTYExecCleaner func(cmd *cobra.Command, h client.Host, id string) error

func newNonTTYExecCleanupError(cmd *cobra.Command, hostName, id string, rm bool, execErr, cleanErr error) error {
	execRep := describe(execErr, cmd)
	cleanRep := describe(cleanErr, cmd)
	action, actionCmd := "stop", "stop"
	if rm {
		action, actionCmd = "remove", "rm"
	}
	rep := execRep
	if errors.Is(execErr, context.Canceled) && rep.code == "internal" {
		rep.code = "cancelled"
		rep.kind = client.KindCancelled
		rep.msg = "the command was cancelled"
		rep.try = ""
		rep.fallbackTry = ""
	}
	rep.bare = false
	rep.user = true
	baseMsg := strings.TrimSuffix(strings.TrimSuffix(rep.msg, "."), " Nothing changed")
	rep.msg = fmt.Sprintf("%s; also could not %s session %s: %s",
		strings.TrimSuffix(baseMsg, "."),
		action,
		shown(hostName)+"/"+shown(id),
		client.CleanLine(cleanRep.msg),
	)
	cleanHint := sessionCommand(hostName, id, actionCmd)
	if rep.try == "" {
		rep.try = cleanHint
	}
	if rep.fallbackTry == "" {
		rep.fallbackTry = cleanHint
	}
	return &combinedReportError{
		rep:      rep,
		primary:  execErr,
		cleanErr: cleanErr,
	}
}

// nonTTYExecEnv selects the extra environment variables to overlay onto a
// non-TTY `new -- <cmd>` ssh-exec invocation (isolation spec 17.6):
//   - On unwalled sessions (including the test-only plain driver at level none),
//     resolved --env and non-SSH-key --secret values enter the command environment.
//   - On walled sandboxes (process, gvisor, microvm), --env is already in the
//     guest environment and only secrets explicitly approved as exposed (never
//     bound secrets, SSH keys or classifier keys) may enter.
func nonTTYExecEnv(s *client.Session, resolved client.NewArgs) map[string]string {
	sshKeys := stringSet(resolved.SSHKeys)
	bound := map[string]bool{}
	if s != nil {
		for _, k := range s.SSHKeys {
			sshKeys[k] = true
		}
		bound = stringSet(s.BoundSecrets)
	}
	sandboxed := s != nil && api.IsWalled(s.Wall) && (s.Wall.Driver != "plain" || s.Wall.Level != api.LevelNone)
	if sandboxed {
		return nonTTYExecSandboxedEnv(s, resolved, sshKeys, bound)
	}
	return nonTTYExecUnwalledEnv(resolved, sshKeys)
}

func stringSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, k := range items {
		m[k] = true
	}
	return m
}

func nonTTYExecSandboxedEnv(s *client.Session, resolved client.NewArgs, sshKeys, bound map[string]bool) map[string]string {
	exposed := s.ExposedSecrets
	if len(exposed) == 0 && len(s.BoundSecrets) == 0 {
		exposed = resolved.ExposedSecrets
	}
	if len(exposed) == 0 || len(resolved.Secrets) == 0 {
		return nil
	}
	classifierKey := ""
	if resolved.Classifier != nil {
		classifierKey = strings.TrimSpace(resolved.Classifier.Key)
	}
	out := make(map[string]string, len(exposed))
	for _, k := range exposed {
		if k == "" || sshKeys[k] || bound[k] || (classifierKey != "" && k == classifierKey) || strings.HasPrefix(k, brand.EnvPrefix()) {
			continue
		}
		if v, ok := resolved.Secrets[k]; ok {
			out[k] = string(v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func nonTTYExecUnwalledEnv(resolved client.NewArgs, sshKeys map[string]bool) map[string]string {
	out := make(map[string]string, len(resolved.Env)+len(resolved.Secrets))
	for k, v := range resolved.Env {
		if k == "" || strings.HasPrefix(k, brand.EnvPrefix()) {
			continue
		}
		out[k] = v
	}
	for k, v := range resolved.Secrets {
		if k == "" || sshKeys[k] || strings.HasPrefix(k, brand.EnvPrefix()) {
			continue
		}
		out[k] = string(v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// finishNewNonTTYExec executes userArgv inside an admitted placeholder session
// when `new ... -- <cmd>` runs without a terminal (such as in CI), cleans up
// if rm is set, and exits with the command's exit code (isolation spec 17.6).
func finishNewNonTTYExec(cmd *cobra.Command, h client.Host, s *client.Session, resolved client.NewArgs, userArgv []string, rm bool) error {
	clean := stopNonTTYExec
	if rm {
		clean = finishThrowaway
	}
	execEnv := nonTTYExecEnv(s, resolved)
	defer clear(execEnv)
	return finishNewNonTTYExecWith(cmd, h, s, userArgv, execEnv, rm, client.RunSessionExecWithEnv, clean)
}

func finishNewNonTTYExecWith(
	cmd *cobra.Command,
	h client.Host,
	s *client.Session,
	userArgv []string,
	execEnv map[string]string,
	rm bool,
	runExec nonTTYExecRunner,
	clean nonTTYExecCleaner,
) error {
	ios := ioOf(cmd)
	code, execErr := runExec(cmd.Context(), h, s, joinShellCommand(userArgv), execEnv, ios.In, ios.Out, ios.ErrOut)
	cleanErr := clean(cmd, h, s.ID)
	if execErr != nil && cleanErr != nil {
		return newNonTTYExecCleanupError(cmd, h.Name, s.ID, rm, execErr, cleanErr)
	}
	if execErr != nil {
		return execErr
	}
	if cleanErr != nil {
		return cleanErr
	}
	if code != 0 {
		return silentError{code: code}
	}
	return nil
}

// stopNonTTYExec stops the placeholder sleep session after a non-TTY
// `new -- <command>` run finishes without `--rm`, leaving the session stopped
// with its workspace and commits on disk instead of leaking a running process.
func stopNonTTYExec(cmd *cobra.Command, h client.Host, id string) error {
	sctx, cancel := context.WithTimeout(client.WithStore(context.WithoutCancel(cmd.Context()), storeOf(cmd)), 30*time.Second)
	defer cancel()
	conn, err := client.Dial(sctx, h, true)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = appFrom(cmd).engine.StopSession(withHookCommand(sctx, cmd), engine.StopSessionRequest{
		Host:   &h,
		Conn:   conn,
		Target: &client.Session{ID: id},
	})
	return err
}

// finishThrowaway calls session.finish for a `new --rm` session through
// internal/engine so removed sessions share ownership-checked per-session
// machine teardown, folder-session cleanup, sync shutdown and rm laptop hooks.
func finishThrowaway(cmd *cobra.Command, h client.Host, id string) error {
	fctx, cancel := context.WithTimeout(client.WithStore(context.WithoutCancel(cmd.Context()), storeOf(cmd)), 30*time.Second)
	defer cancel()
	conn, err := client.Dial(fctx, h, true)
	if err != nil {
		return err
	}
	defer conn.Close()
	res, err := appFrom(cmd).engine.FinishThrowawaySession(withHookCommand(fctx, cmd), engine.FinishThrowawayRequest{
		Host: h,
		Conn: conn,
		ID:   id,
	})
	if err != nil {
		return err
	}
	if res.MachineDestroyed && !jsonOn(cmd) && h.Machine != nil {
		say(cmd, "Destroyed %s machine %s and forgot %s.\n", shown(h.Machine.Provider), shown(h.Machine.ID), shown(h.Name))
	}
	if res.Result.Action != "removed" && res.Result.Message != "" {
		say(cmd, "%s.\n", shown(res.Result.Message))
	}
	return nil
}
