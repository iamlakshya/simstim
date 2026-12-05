//go:build linux || darwin

package guest

import (
	"context"
	"encoding/binary"
	"io"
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
	// Simulate non-root EUID so credential drop does not block access to the
	// 0700 test temp dir and stub script when tests execute as uid 0.
	oldEUID := currentEUID
	currentEUID = func() int { return GuestAgentUID }
	t.Cleanup(func() { currentEUID = oldEUID })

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

	// Also verify shutdown does not deadlock when the SFTP server's response
	// write is blocked on stream backpressure (holding pkg/sftp's conn.Mutex).
	t.Run("blocked_response_write", func(t *testing.T) {
		tmp2 := t.TempDir()
		home2 := filepath.Join(tmp2, "home")
		keepDir2 := filepath.Join(tmp2, "keep")
		for _, d := range []string{home2, keepDir2} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(home2, ".bash_history"), []byte("saved-after-stall\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home2, "big.bin"), make([]byte, 64<<10), 0o600); err != nil {
			t.Fatal(err)
		}

		sc, gc := net.Pipe()
		sup2 := link.New(sc, link.Supervisor, link.Options{Window: 8 << 10})
		gst2 := link.New(gc, link.Guest, link.Options{Window: 8 << 10})
		defer func() {
			_ = sup2.Close()
			_ = gst2.Close()
		}()

		r2 := &runner{
			runDir:       tmp2,
			opts:         RunOptions{SaveRootDir: keepDir2},
			guestHome:    home2,
			keepFiles:    []string{".bash_history"},
			holders:      map[string]*managedHolder{},
			managed:      map[int]struct{}{},
			execs:        map[string]*pendingExec{},
			freezer:      newFSFreezer(RunOptions{}),
			shutdownDone: make(chan struct{}),
			stopCh:       make(chan struct{}),
		}

		done2 := make(chan struct{})
		go func() {
			defer close(done2)
			st, err := gst2.Accept(t.Context())
			if err != nil {
				return
			}
			r2.serveSFTP(t.Context(), st)
		}()

		st, err := sup2.Open(t.Context(), link.KindSFTP, SFTPHeader{WorkDir: home2})
		if err != nil {
			t.Fatalf("open sftp stream: %v", err)
		}
		defer st.Close()

		writePkt := func(pktType byte, body []byte) {
			t.Helper()
			hdr := make([]byte, 5)
			binary.BigEndian.PutUint32(hdr[:4], uint32(1+len(body)))
			hdr[4] = pktType
			if _, err := st.Write(append(hdr, body...)); err != nil {
				t.Fatalf("write sftp packet %d: %v", pktType, err)
			}
		}
		readPkt := func() (byte, []byte) {
			t.Helper()
			var lenBuf [4]byte
			if _, err := io.ReadFull(st, lenBuf[:]); err != nil {
				t.Fatalf("read sftp packet length: %v", err)
			}
			n := binary.BigEndian.Uint32(lenBuf[:])
			buf := make([]byte, n)
			if _, err := io.ReadFull(st, buf); err != nil {
				t.Fatalf("read sftp packet body: %v", err)
			}
			return buf[0], buf[1:]
		}

		// SFTP v3 handshake (SSH_FXP_INIT=1 -> SSH_FXP_VERSION=2).
		initBody := make([]byte, 4)
		binary.BigEndian.PutUint32(initBody, 3)
		writePkt(1, initBody)
		if typ, _ := readPkt(); typ != 2 {
			t.Fatalf("handshake reply type = %d, want 2 (FXP_VERSION)", typ)
		}

		// SSH_FXP_OPEN=3 for "big.bin" -> SSH_FXP_HANDLE=102.
		var openBody []byte
		openBody = binary.BigEndian.AppendUint32(openBody, 1) // req id
		openBody = binary.BigEndian.AppendUint32(openBody, uint32(len("big.bin")))
		openBody = append(openBody, "big.bin"...)
		openBody = binary.BigEndian.AppendUint32(openBody, 0x00000001) // FXF_READ
		openBody = binary.BigEndian.AppendUint32(openBody, 0)          // attrs flags
		writePkt(3, openBody)
		typ, hBody := readPkt()
		if typ != 102 || len(hBody) < 8 {
			t.Fatalf("open reply = (type=%d, len=%d), want FXP_HANDLE", typ, len(hBody))
		}
		hLen := binary.BigEndian.Uint32(hBody[4:8])
		handle := hBody[8 : 8+hLen]

		// Request 32 KiB (> 8 KiB window) and read only 1 byte of the reply so
		// the SFTP server blocks inside sendPacket -> st.Write holding conn.Mutex.
		var readBody []byte
		readBody = binary.BigEndian.AppendUint32(readBody, 2) // req id
		readBody = binary.BigEndian.AppendUint32(readBody, uint32(len(handle)))
		readBody = append(readBody, handle...)
		readBody = binary.BigEndian.AppendUint64(readBody, 0)
		readBody = binary.BigEndian.AppendUint32(readBody, 32<<10)
		writePkt(5, readBody) // SSH_FXP_READ=5

		var one [1]byte
		if _, err := io.ReadFull(st, one[:]); err != nil {
			t.Fatalf("wait for SFTP response write start: %v", err)
		}

		shutDone := make(chan struct{})
		go func() {
			defer close(shutDone)
			r2.shutdown(time.Second)
		}()
		select {
		case <-shutDone:
		case <-time.After(2 * time.Second):
			_ = st.Close()
			t.Fatal("shutdown deadlocked while SFTP response write was blocked on stream backpressure")
		}
		<-done2

		saved2, err := os.ReadFile(filepath.Join(keepDir2, ".bash_history"))
		if err != nil || string(saved2) != "saved-after-stall\n" {
			t.Fatalf("saved keep file after blocked SFTP = %q (%v), want saved-after-stall\\n", string(saved2), err)
		}
	})
}
