//go:build linux

package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	maxSaveConverterStdout = 16 << 20
	maxSaveConverterStderr = 64 << 10
	saveTarDrainGrace      = 2 * time.Second
)

type converterReply struct {
	Meta  *image.SaveMeta `json:"meta,omitempty"`
	Error *proto.Error    `json:"error,omitempty"`
}

// limitedBuffer keeps at most limit bytes in memory while still draining the
// child pipe so a noisy or misbehaving converter cannot exhaust supervisor RAM.
type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if rem := b.limit - b.buf.Len(); rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitedBuffer) Len() int       { return b.buf.Len() }
func (b *limitedBuffer) String() string { return b.buf.String() }

func runJailedSaveConverter(
	ctx context.Context,
	exe string,
	tarStream io.ReadCloser,
	stageDir, saveID string,
	cfg image.SaveStageConfig,
	memMax int64,
	hostLabel string,
	sessionStopped func() bool,
) (image.SaveMeta, error) {
	scoped, err := host.SaveScopeWanted(ctx)
	if err != nil {
		return image.SaveMeta{}, &image.Error{
			Code:    "image_save_failed",
			Message: fmt.Sprintf("could not check the systemd user manager before starting the image converter: %v", err),
			Hint:    fmt.Sprintf("Run `%s host doctor %s` to check the host's systemd user manager.", brand.Name, hostPlaceholder(hostLabel)),
		}
	}

	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return image.SaveMeta{}, fmt.Errorf("encode image save config: %w", err)
	}
	defer clear(cfgBytes)

	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		return image.SaveMeta{}, fmt.Errorf("create image converter pipe: %w", err)
	}
	spec := jail.ConverterSpec(
		[]string{exe, "image-save-convert", stageDir, saveID},
		nil,
		[]string{stageDir},
	)
	spec.Files = []*os.File{cfgR}
	spec.ExecHelper = exe

	cmd, err := jail.Command(ctx, spec)
	if err != nil {
		_ = cfgR.Close()
		_ = cfgW.Close()
		return image.SaveMeta{}, fmt.Errorf("prepare jailed image converter: %w", err)
	}

	var scopeUnit string
	if scoped {
		scopeUnit = host.SaveScopeUnit(saveID)
		cmd = wrapSaveConverterScope(ctx, cmd, scopeUnit, memMax)
	}

	stdout := &limitedBuffer{limit: maxSaveConverterStdout}
	stderr := &limitedBuffer{limit: maxSaveConverterStderr}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		_ = cfgR.Close()
		_ = cfgW.Close()
		jail.CloseInternalFiles(cmd, len(spec.Files))
		return image.SaveMeta{}, fmt.Errorf("create image converter stdin pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		_ = cfgR.Close()
		_ = cfgW.Close()
		jail.CloseInternalFiles(cmd, len(spec.Files))
		return image.SaveMeta{}, fmt.Errorf("start jailed image converter: %w", err)
	}
	_ = cfgR.Close()
	jail.CloseInternalFiles(cmd, len(spec.Files))

	copyDone := make(chan error, 1)
	go func() {
		var copyErr error
		if tarStream != nil {
			_, copyErr = io.Copy(stdinPipe, tarStream)
		}
		_ = stdinPipe.Close()
		copyDone <- copyErr
	}()

	writeDone := make(chan error, 1)
	go func() {
		_, werr := cfgW.Write(cfgBytes)
		cerr := cfgW.Close()
		if werr != nil {
			writeDone <- werr
			return
		}
		writeDone <- cerr
	}()

	waitErr := cmd.Wait()
	var scopeErr error
	if waitErr != nil && scopeUnit != "" {
		scopeErr = host.StopScope(ctx, scopeUnit)
	}
	copyErr := finishSaveTarCopy(ctx, tarStream, copyDone, waitErr, saveTarDrainGrace)
	<-writeDone

	stopped := sessionStopped != nil && sessionStopped()
	meta, err := decodeSaveConverterResult(ctx, stdout.Bytes(), stderr.String(), waitErr, copyErr, cfg.Ref, hostLabel, stopped)
	if scopeErr == nil && err != nil && scopeUnit != "" {
		scopeErr = host.StopScope(ctx, scopeUnit)
	}
	if scopeErr != nil {
		return image.SaveMeta{}, wrapSaveScopeTeardownError(scopeErr, err)
	}
	return meta, err
}

func wrapSaveScopeTeardownError(scopeErr, convErr error) error {
	if convErr != nil {
		return fmt.Errorf("%w: %w (after converter error: %w)", errSaveScopeTeardownFailed, scopeErr, convErr)
	}
	return fmt.Errorf("%w: %w", errSaveScopeTeardownFailed, scopeErr)
}

// finishSaveTarCopy joins the tarStream -> converter stdin copy goroutine
// without turning a valid stream's pending FIN into net.ErrClosed. Go's
// archive/tar.Reader returns io.EOF right after the two 512-byte zero blocks
// before observing stdin EOF, so on a clean converter exit (waitErr == nil)
// wait up to grace (or ctx.Done()) for copyDone before closing tarStream.
func finishSaveTarCopy(ctx context.Context, tarStream io.ReadCloser, copyDone <-chan error, waitErr error, grace time.Duration) error {
	if tarStream != nil {
		defer func() { _ = tarStream.Close() }()
	}
	if waitErr == nil && tarStream != nil {
		if grace <= 0 {
			grace = saveTarDrainGrace
		}
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case err := <-copyDone:
			return err
		case <-ctx.Done():
			_ = tarStream.Close()
			return <-copyDone
		case <-timer.C:
			_ = tarStream.Close()
			return <-copyDone
		}
	}
	if tarStream != nil {
		_ = tarStream.Close()
	}
	return <-copyDone
}

func decodeSaveConverterResult(ctx context.Context, stdoutBytes []byte, stderrText string, waitErr, copyErr error, ref, hostLabel string, stopped bool) (image.SaveMeta, error) {
	var rep converterReply
	if len(stdoutBytes) > 0 && json.Unmarshal(stdoutBytes, &rep) == nil {
		if rep.Error != nil {
			if stopped && rep.Error.Code != image.CodeSecret {
				return image.SaveMeta{}, errSaveLinkLost
			}
			return image.SaveMeta{}, &image.Error{
				Code:    rep.Error.Code,
				Message: rep.Error.Message,
				Hint:    rep.Error.Hint,
			}
		}
		if waitErr == nil && rep.Meta != nil {
			if copyErr != nil {
				if stopped || isLostSaveLinkError(copyErr) {
					return image.SaveMeta{}, errSaveLinkLost
				}
				return image.SaveMeta{}, fmt.Errorf("read guest filesystem stream: %w", copyErr)
			}
			return *rep.Meta, nil
		}
	}
	if waitErr != nil {
		if stopped {
			return image.SaveMeta{}, errSaveLinkLost
		}
		if ctx.Err() == nil && isConverterOOMKill(waitErr) {
			return image.SaveMeta{}, &image.Error{
				Code:    image.CodeNoRoom,
				Message: fmt.Sprintf("the image converter ran out of memory while saving %s (the session is still running)", ref),
				Hint:    fmt.Sprintf("Free memory on %s or remove large files from the sandbox, then save again.", hostPlaceholder(hostLabel)),
			}
		}
		if msg := strings.TrimSpace(stderrText); msg != "" {
			return image.SaveMeta{}, fmt.Errorf("jailed image converter failed: %s", msg)
		}
		return image.SaveMeta{}, fmt.Errorf("jailed image converter failed: %w", waitErr)
	}
	return image.SaveMeta{}, errors.New("jailed image converter returned an empty reply")
}

// wrapSaveConverterScope runs cmd inside a transient sibling systemd scope
// under brand.Slice with its own MemoryMax, MemorySwapMax=0 and OOMPolicy=kill.
// Running the converter in a sibling scope keeps its heap and writeback page
// cache out of the session's own cgroup so an OOM in the converter never kills
// the running microvm.
func wrapSaveConverterScope(ctx context.Context, cmd *exec.Cmd, scopeUnit string, memMax int64) *exec.Cmd {
	scopeArgs := host.SaveScopeArgv(scopeUnit, memMax)
	childArgv := make([]string, 0, len(scopeArgs)-1+len(cmd.Args))
	childArgv = append(childArgv, scopeArgs[1:]...)
	childArgv = append(childArgv, cmd.Path)
	if len(cmd.Args) > 1 {
		childArgv = append(childArgv, cmd.Args[1:]...)
	}
	wrapped := exec.CommandContext(ctx, scopeArgs[0], childArgv...)
	wrapped.Dir = cmd.Dir
	wrapped.ExtraFiles = cmd.ExtraFiles
	// Leave wrapped.Env nil so systemd-run --user inherits XDG_RUNTIME_DIR and
	// DBUS_SESSION_BUS_ADDRESS; bwrap (--clearenv) and jail-exec (cfg.Env) still
	// apply the clean converter environment inside the jail.
	wrapped.Cancel = func() error {
		scopeErr := host.StopScope(ctx, scopeUnit)
		var killErr error
		if wrapped.Process != nil {
			killErr = wrapped.Process.Kill()
		}
		return errors.Join(scopeErr, killErr)
	}
	wrapped.WaitDelay = 5 * time.Second
	return wrapped
}

func isConverterOOMKill(err error) bool {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return false
	}
	if ee.ExitCode() == 137 {
		return true
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
		return ws.Signaled() && ws.Signal() == syscall.SIGKILL
	}
	return false
}
