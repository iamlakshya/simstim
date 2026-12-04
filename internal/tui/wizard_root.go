package tui

import (
	"context"
	"fmt"
	"os"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
)

func (w *wizard) rootStepCanRun() bool {
	return w.sandboxProbe != nil && w.sandboxProbe.Sudo
}

func (w *wizard) rootStepUntrusted() bool {
	return !w.host.Trusted || client.IsSharedHost(w.host)
}

func (w *wizard) rootStepDefaultRun() bool {
	return !w.rootStepUntrusted() && w.rootStepCanRun() && w.sandboxProbe.Started == 0
}

func (w *wizard) rootStepConfirmPrompt() string {
	if client.IsSharedHost(w.host) {
		return fmt.Sprintf("%s is a shared host. Type %s to run with sudo:", w.host.Name, w.host.Name)
	}
	return fmt.Sprintf("%s is untrusted. Type %s to run with sudo:", w.host.Name, w.host.Name)
}

func (w *wizard) rootStepKey(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if w.run {
		return nil
	}
	ks := k.String()
	if w.rootConfirm {
		switch ks {
		case "enter":
			typed := w.rootIn.value()
			if typed == w.host.Name {
				w.rootConfirm = false
				return w.runRootStepExec(m)
			}
			w.err = &client.UserError{
				Msg:  fmt.Sprintf("type %q exactly to run the root step with sudo", w.host.Name),
				Hint: "Press Esc to cancel, or p to print the script for the owner.",
				Code: "confirm_mismatch",
				Kind: client.KindUsage,
			}
			return nil
		default:
			w.rootIn.key(k)
			return nil
		}
	}
	if w.rootPendingSave != nil {
		switch ks {
		case "enter", "r":
			sb, ok := m.be.(wizardSandboxBackend)
			if !ok {
				w.rootPendingSave = nil
				return w.finishRootStepAfterSave(m)
			}
			w.err = nil
			return w.saveRootStepRecord(m, sb, *w.rootPendingSave)
		case "p":
			return w.printRootStepScript(m)
		case "s":
			w.err = nil
			w.rootPendingSave = nil
			return w.finishRootStepAfterSave(m)
		}
		return nil
	}
	switch ks {
	case "enter":
		if w.rootStepDefaultRun() {
			return w.runRootStepExec(m)
		}
		return w.printRootStepScript(m)
	case "p":
		return w.printRootStepScript(m)
	case "r":
		if !w.rootStepCanRun() {
			w.err = &client.UserError{
				Msg:  w.host.Name + " has no sudo for the root step",
				Hint: "Press p to print the script for the owner.",
				Code: "no_sudo",
				Kind: client.KindFailed,
			}
			return nil
		}
		if w.rootStepUntrusted() {
			w.rootConfirm = true
			w.rootIn = newInput("", w.host.Name)
			w.err = nil
			return nil
		}
		return w.runRootStepExec(m)
	case "s":
		w.err = nil
		return w.startSandboxBoot(m)
	}
	return nil
}

func (w *wizard) printRootStepScript(m *Model) tea.Cmd {
	w.err = nil
	ctx, seq := w.beginSandboxOp(m)
	be, hostName, script := m.be, w.host.Name, w.rootPlan.Script
	return m.bgCmdFrom(ctx, func(cctx context.Context) tea.Msg {
		if err := cctx.Err(); err != nil {
			return sandboxRootScriptMsg{owner: w, seq: seq, err: err}
		}
		var path, sha string
		var err error
		if sb, ok := be.(wizardSandboxBackend); ok {
			path, sha, err = sb.WriteRootScript(hostName, script)
		} else {
			dir, wdErr := os.Getwd()
			if wdErr != nil || dir == "" {
				return sandboxRootScriptMsg{
					owner: w,
					seq:   seq,
					err: &client.UserError{
						Msg:  "cannot find the current working folder to write the root script",
						Hint: "Change to a writable folder and try again.",
						Code: "write_failed",
					},
				}
			}
			path, sha, err = client.WriteRootStepScript(dir, hostName, script)
		}
		return sandboxRootScriptMsg{owner: w, seq: seq, path: path, sha: sha, err: err}
	})
}

func (w *wizard) onSandboxRootScript(msg sandboxRootScriptMsg) tea.Cmd {
	if !w.owns(msg.owner, msg.seq) || w.step != wzRootStep || !w.run {
		return nil
	}
	w.run = false
	w.finishOp()
	if msg.err != nil {
		w.err = msg.err
		return nil
	}
	w.rootNote = fmt.Sprintf("Wrote %s (SHA-256 %s). Run on %s: sudo sh %s",
		msg.path, shortRootSHA(msg.sha), w.host.Name, client.ShellQuote(msg.path))
	return nil
}

func (w *wizard) runRootStepExec(m *Model) tea.Cmd {
	sb, ok := m.be.(wizardSandboxBackend)
	if !ok {
		w.err = &client.UserError{
			Msg:  "cannot run sudo from this backend",
			Hint: "Press p to print the root script instead.",
			Code: "root_step_failed",
		}
		return nil
	}
	w.err = nil
	w.stop()
	w.run = true
	seq := w.seq
	hostCfg, script := w.host, w.rootPlan.Script
	fallbackCtx := m.rootContext()
	var x *funcExec
	x = &funcExec{runCtx: func(ctx context.Context, in, out *os.File) error {
		if ctx == nil || ctx == context.Background() {
			ctx = fallbackCtx
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		cmd, err := sb.RootApplyCmd(ctx, hostCfg, script)
		if err != nil {
			return err
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, x.stderr(out)
		return cmd.Run()
	}}
	return m.execWithInput(x, func(err error) tea.Msg {
		return sandboxRootDoneMsg{owner: w, seq: seq, err: err}
	})
}

func (w *wizard) onSandboxRootDone(m *Model, msg sandboxRootDoneMsg) tea.Cmd {
	if !w.owns(msg.owner, msg.seq) || w.step != wzRootStep || !w.run {
		return nil
	}
	w.run = false
	w.finishOp()
	if msg.err != nil {
		w.err = &client.UserError{
			Msg:  fmt.Sprintf("the root step failed on %s: %v", w.host.Name, msg.err),
			Hint: "Press p to print the script, or s to skip and keep the current level.",
			Code: "root_step_failed",
		}
		return nil
	}
	if sb, ok := m.be.(wizardSandboxBackend); ok {
		rec := client.RootStepRecord{
			Host:         w.host.Name,
			User:         w.rootPlan.User,
			Steps:        w.rootPlan.StepIDs(),
			UndoScript:   w.rootPlan.UndoScript,
			UndoPath:     w.rootPlan.UndoPath,
			ScriptSHA256: w.rootPlan.ScriptSHA256,
			Mode:         "run",
		}
		w.rootPendingSave = &rec
		return w.saveRootStepRecord(m, sb, rec)
	}
	return w.finishRootStepAfterSave(m)
}

func (w *wizard) saveRootStepRecord(m *Model, sb wizardSandboxBackend, rec client.RootStepRecord) tea.Cmd {
	ctx, seq := w.beginSandboxOp(m)
	return m.bgCmdFrom(ctx, func(cctx context.Context) tea.Msg {
		if err := cctx.Err(); err != nil {
			return sandboxRootSavedMsg{owner: w, seq: seq, err: err}
		}
		return sandboxRootSavedMsg{owner: w, seq: seq, err: sb.SaveRootStep(rec)}
	})
}

func (w *wizard) onSandboxRootSaved(m *Model, msg sandboxRootSavedMsg) tea.Cmd {
	if !w.owns(msg.owner, msg.seq) || w.step != wzRootStep || !w.run {
		return nil
	}
	w.run = false
	w.finishOp()
	if msg.err != nil {
		w.rootNote = "The root step succeeded on " + w.host.Name + ", so sudo will not run again."
		w.err = &client.UserError{
			Msg:  fmt.Sprintf("could not record the completed root step for %s: %v", w.host.Name, msg.err),
			Hint: "Press Enter or r to retry saving the record without rerunning sudo, or s to continue.",
			Code: "root_step_save_failed",
		}
		return nil
	}
	w.rootPendingSave = nil
	w.err = nil
	return w.finishRootStepAfterSave(m)
}

func (w *wizard) finishRootStepAfterSave(m *Model) tea.Cmd {
	if w.rootPlan.NeedsReboot {
		w.rootNote = "Access starts after the next reboot of " + w.host.Name + "."
		return w.startSandboxBoot(m)
	}
	return w.startSandboxesMode(m, true)
}

func shortRootSHA(sum string) string {
	if len(sum) <= 12 {
		return sum
	}
	return sum[:12]
}
