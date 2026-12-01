//go:build linux || darwin

package guest

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/link"
)

func TestServeSFTPAsAgentPlacesPIDInAgentCgroupAndUnblocksOnCancel(t *testing.T) {
	tmp := t.TempDir()
	cgDir := filepath.Join(tmp, "cgroup-agent")
	if err := os.MkdirAll(cgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	procsPath := filepath.Join(cgDir, "cgroup.procs")
	if err := os.WriteFile(procsPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	startedFile := filepath.Join(tmp, "sftp.pid")
	stub := filepath.Join(tmp, "stub-sftp")
	script := "#!/bin/sh\necho $$ > " + strconv.Quote(startedFile) + "\nexec sleep 30\n"
	if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(brand.Env("GUEST_HELPER"), stub)

	supConn, guestConn := net.Pipe()
	sup := link.New(supConn, link.Supervisor, link.Options{})
	gst := link.New(guestConn, link.Guest, link.Options{})
	defer func() {
		_ = sup.Close()
		_ = gst.Close()
	}()

	r := &runner{
		opts: RunOptions{
			MicroVM:        true,
			AgentCgroupDir: cgDir,
		},
		managed: map[int]struct{}{},
	}

	sftpCtx, sftpCancel := context.WithCancel(context.Background())
	defer sftpCancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		st, err := gst.Accept(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		r.serveSFTPAsAgent(sftpCtx, st, tmp)
	}()

	// Open a stream and intentionally keep it open (peer never writes or closes)
	// to verify ctx cancellation unblocks cmd.Wait() and its stdin copy goroutine.
	openCtx, openCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer openCancel()
	supStream, err := sup.Open(openCtx, link.KindSFTP, SFTPHeader{WorkDir: tmp})
	if err != nil {
		t.Fatalf("open sftp stream: %v", err)
	}
	defer supStream.Close()

	pid := waitForPIDFile(t, startedFile, 3*time.Second)
	sftpCancel()

	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("serveSFTPAsAgent hung after context cancellation while peer stream stayed open")
	}

	rawProcs, err := os.ReadFile(procsPath)
	if err != nil {
		t.Fatalf("read cgroup.procs: %v", err)
	}
	if strings.TrimSpace(string(rawProcs)) != strconv.Itoa(pid) {
		t.Fatalf("cgroup.procs = %q, want child pid %d", strings.TrimSpace(string(rawProcs)), pid)
	}
}
