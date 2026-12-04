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

	sftpCtx, sftpCancel := context.WithCancel(t.Context())
	defer sftpCancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		st, err := gst.Accept(sftpCtx)
		if err != nil {
			return
		}
		defer st.Close()
		r.serveSFTPAsAgent(sftpCtx, st, tmp)
	}()

	// Open a stream and intentionally keep it open (peer never writes or closes)
	// to verify ctx cancellation unblocks cmd.Wait() and its stdin copy goroutine.
	openCtx, openCancel := context.WithTimeout(t.Context(), 5*time.Second)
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

	// Once stopping is true, serveSFTPAsAgent must refuse to launch a subprocess.
	marker := filepath.Join(tmp, "spawned-after-stop")
	stub2 := filepath.Join(tmp, "stub-sftp-stop")
	if err := os.WriteFile(stub2, []byte("#!/bin/sh\necho ran > "+strconv.Quote(marker)+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(brand.Env("GUEST_HELPER"), stub2)
	r.mu.Lock()
	r.stopping = true
	r.mu.Unlock()
	supConn2, guestConn2 := net.Pipe()
	sup2 := link.New(supConn2, link.Supervisor, link.Options{})
	gst2 := link.New(guestConn2, link.Guest, link.Options{})
	defer func() {
		_ = sup2.Close()
		_ = gst2.Close()
	}()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		st, err := gst2.Accept(t.Context())
		if err != nil {
			return
		}
		defer st.Close()
		r.serveSFTPAsAgent(t.Context(), st, tmp)
	}()
	st2, err := sup2.Open(t.Context(), link.KindSFTP, SFTPHeader{WorkDir: tmp})
	if err != nil {
		t.Fatalf("open sftp stream 2: %v", err)
	}
	defer st2.Close()
	<-done2
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("serveSFTPAsAgent spawned subprocess while stopping: stat err = %v", err)
	}
}

func TestShutdownStopsAndJoinsActiveSFTPBeforeSavingKeepFiles(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	keepDir := filepath.Join(tmp, "keep")
	for _, d := range []string{home, keepDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".bash_history"), []byte("clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	supConn, guestConn := net.Pipe()
	sup := link.New(supConn, link.Supervisor, link.Options{})
	gst := link.New(guestConn, link.Guest, link.Options{})
	defer func() {
		_ = sup.Close()
		_ = gst.Close()
	}()

	r := &runner{
		runDir:       tmp,
		opts:         RunOptions{SaveRootDir: keepDir},
		guestHome:    home,
		keepFiles:    []string{".bash_history"},
		holders:      map[string]*managedHolder{},
		managed:      map[int]struct{}{},
		execs:        map[string]*pendingExec{},
		freezer:      newFSFreezer(RunOptions{}),
		shutdownDone: make(chan struct{}),
		stopCh:       make(chan struct{}),
	}

	sftpDone := make(chan struct{})
	sftpAccepted := make(chan struct{})
	go func() {
		defer close(sftpDone)
		st, err := gst.Accept(t.Context())
		if err != nil {
			return
		}
		close(sftpAccepted)
		r.serveSFTP(t.Context(), st)
	}()

	supStream, err := sup.Open(t.Context(), link.KindSFTP, SFTPHeader{WorkDir: home})
	if err != nil {
		t.Fatalf("open sftp stream: %v", err)
	}
	defer supStream.Close()
	<-sftpAccepted

	for {
		r.mu.Lock()
		n := len(r.activeExecs)
		r.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}

	r.shutdown(time.Second)
	<-sftpDone

	saved, err := os.ReadFile(filepath.Join(keepDir, ".bash_history"))
	if err != nil || string(saved) != "clean\n" {
		t.Fatalf("saved keep file = %q (%v), want clean\\n", string(saved), err)
	}
}
