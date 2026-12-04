package guest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/link"
)

// RunSFTPServer serves the SFTP protocol over in and out rooted at workDir.
// Used by the internal "wall-sftp" helper subcommand so microvm SFTP sessions
// run strictly as user agent (uid 1000) rather than root (spec 17.7, 21.1).
func RunSFTPServer(workDir string, in io.Reader, out io.Writer) error {
	var opts []sftp.ServerOption
	if workDir != "" {
		opts = append(opts, sftp.WithServerWorkingDirectory(workDir))
	}
	srv, err := sftp.NewServer(rwcPair{Reader: in, Writer: out}, opts...)
	if err != nil {
		return fmt.Errorf("start guest sftp server: %w", err)
	}
	defer srv.Close()
	if err := srv.Serve(); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("serve guest sftp: %w", err)
	}
	return nil
}

type rwcPair struct {
	io.Reader
	io.Writer
}

func (rwcPair) Close() error { return nil }

// serveSFTP serves the SFTP protocol over a link.KindSFTP stream inside the
// sandbox as the guest user (agent), rooted at the session's workspace
// (isolation spec 17.7, 21.1).
func (r *runner) serveSFTP(ctx context.Context, st *link.Stream) {
	defer st.Close()
	sftpCtx, releaseExec, ok := r.beginExec(ctx)
	if !ok {
		_ = st.CloseRefused()
		return
	}
	defer releaseExec()

	var hdr SFTPHeader
	_ = st.Header(&hdr)

	workDir, _, err := r.sessionContext(hdr.Session)
	if err != nil {
		_ = st.CloseRefused()
		return
	}
	if workDir == "" && hdr.WorkDir != "" {
		workDir = hdr.WorkDir
	}
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	if r.opts.MicroVM && os.Geteuid() == 0 {
		r.serveSFTPAsAgent(sftpCtx, st, workDir)
		return
	}
	var opts []sftp.ServerOption
	if workDir != "" {
		opts = append(opts, sftp.WithServerWorkingDirectory(workDir))
	}
	srv, err := sftp.NewServer(st, opts...)
	if err != nil {
		return
	}
	defer srv.Close()

	stop := context.AfterFunc(sftpCtx, func() {
		_ = srv.Close()
		_ = st.Close()
	})
	defer stop()

	_ = srv.Serve()
}

func (r *runner) serveSFTPAsAgent(ctx context.Context, st *link.Stream, workDir string) {
	exe, perr := guestHelperExecutable()
	if perr != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = st.Close() })
	defer stop()

	cmd, release, err := r.startAgentManagedCmd(func(cgFD int) (*exec.Cmd, func(), error) {
		//nolint:gosec // G702: exe is wall-init's own read-only helper binary
		c := exec.CommandContext(ctx, exe, "wall-sftp", workDir)
		c.Dir = workDir
		c.Stdin = st
		c.Stdout = st
		c.WaitDelay = 2 * time.Second
		setAgentExecCredential(c, r.agentGroups())
		if cgFD >= 0 {
			setCmdCgroupFD(c, cgFD)
		}
		return c, nil, nil
	}, false, true)
	if err != nil {
		return
	}
	_ = cmd.Wait()
	release()
}
