package guest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/link"
)

func TestServePortRelaysLoopbackTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	supConn, guestConn := net.Pipe()
	runDir := t.TempDir()
	done := make(chan error, 1)
	go func() { done <- RunConn(guestConn, runDir) }()

	sess := link.New(supConn, link.Supervisor, link.Options{})
	t.Cleanup(func() {
		_ = sess.Close()
		<-done
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Valid port relays bytes cleanly both ways and propagates half-close.
	st, err := sess.Open(ctx, link.KindPort, PortHeader{Port: port})
	if err != nil {
		t.Fatalf("open port stream: %v", err)
	}
	want := "hello through guest port stream"
	if _, err := st.Write([]byte(want)); err != nil {
		t.Fatalf("write port stream: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("close-write port stream: %v", err)
	}
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("read port stream: %v", err)
	}
	_ = st.Close()
	if string(got) != want {
		t.Fatalf("echoed %q, want %q", got, want)
	}

	// Out-of-range port closes cleanly without breaking the link.
	bad, err := sess.Open(ctx, link.KindPort, PortHeader{Port: 0})
	if err != nil {
		t.Fatalf("open invalid port stream: %v", err)
	}
	if b, _ := io.ReadAll(bad); len(b) != 0 {
		t.Fatalf("invalid port returned %q", b)
	}
	_ = bad.Close()
}

func makeFakeProc(t *testing.T, files map[string]string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "proc")
	for rel, body := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if target, ok := strings.CutPrefix(body, "->"); ok {
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const fakeTCPHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func fakeTCPLine(local, inode string) string {
	return "   0: " + local + " 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 " + inode + " 1 0000000000000000 100 0 0 10 0\n"
}

func TestListSandboxPortsIsolatedPIDNS(t *testing.T) {
	// Process-wall layout: PID 1 = bwrap stub, PID 2 = wall-init (owns proxy
	// :3128 & dns :53), PID 10 = guest holder, PID 20 = agent (:3000),
	// PID 30 = exec command (:8765), PID 40 = backgrounded server reparented to PID 1 (:9000).
	proc := makeFakeProc(t, map[string]string{
		"1/comm":  "bwrap\n",
		"2/comm":  "wall-init\n",
		"2/fd/3":  "->socket:[1111]",
		"2/fd/4":  "->socket:[1112]",
		"10/comm": "holder\n",
		"10/fd/3": "->socket:[2222]",
		"20/comm": "node\n",
		"20/fd/3": "->socket:[3000]",
		"30/comm": "python3\n",
		"30/fd/3": "->socket:[8765]",
		"40/comm": "python3\n",
		"40/fd/3": "->socket:[9000]",
		"net/tcp": fakeTCPHeader +
			fakeTCPLine("0100007F:0C38", "1111") + // 127.0.0.1:3128 (wall-init proxy - excluded)
			fakeTCPLine("0100007F:0035", "1112") + // 127.0.0.1:53 (wall-init dns - excluded)
			fakeTCPLine("0100007F:0BB8", "3000") + // 127.0.0.1:3000 (agent)
			fakeTCPLine("00000000:223D", "8765"), // 0.0.0.0:8765 (exec)
		"net/tcp6": fakeTCPHeader +
			fakeTCPLine("00000000000000000000000001000000:2328", "9000"), // [::1]:9000 (reparented exec bg)
	})

	got := listSandboxPortsAt(proc, 2, true, []int{10}, []int{20}, nil, nil)
	want := []api.Port{
		{Port: 3000, Address: "127.0.0.1", PID: 20, Process: "node"},
		{Port: 8765, Address: "0.0.0.0", PID: 30, Process: "python3"},
		{Port: 9000, Address: "::1", PID: 40, Process: "python3"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("listSandboxPortsAt(isolated) =\n  %+v\nwant:\n  %+v", got, want)
	}
}

func TestListSandboxPortsSharedPIDNS(t *testing.T) {
	// Shared host PID namespace (test-only plain driver): must find agent tree,
	// active exec tree, and backgrounded exec process matched by PGID while
	// excluding unrelated host processes and wall-init itself.
	proc := makeFakeProc(t, map[string]string{
		"10/stat":  "10 (wall-init) S 1 10 10 0",
		"10/comm":  "wall-init\n",
		"10/fd/3":  "->socket:[1111]",
		"20/stat":  "20 (agent) S 15 20 20 0",
		"21/stat":  "21 (node) S 20 20 20 0",
		"21/comm":  "node\n",
		"21/fd/3":  "->socket:[3000]",
		"30/stat":  "30 (sh) S 10 30 30 0",
		"31/stat":  "31 (python3) S 30 30 30 0",
		"31/comm":  "python3\n",
		"31/fd/3":  "->socket:[8765]",
		"40/stat":  "40 (python3) S 1 35 35 0", // parent sh (35) exited, PGID=35 remains
		"40/comm":  "python3\n",
		"40/fd/3":  "->socket:[9000]",
		"999/stat": "999 (sshd) S 1 999 999 0", // unrelated host daemon
		"999/comm": "sshd\n",
		"999/fd/3": "->socket:[2222]",
		"net/tcp": fakeTCPHeader +
			fakeTCPLine("0100007F:0C38", "1111") + // wall-init proxy (excluded)
			fakeTCPLine("0100007F:0BB8", "3000") + // agent child
			fakeTCPLine("00000000:223D", "8765") + // active exec child
			fakeTCPLine("00000000:2328", "9000") + // backgrounded exec child via PGID 35
			fakeTCPLine("00000000:0016", "2222"), // host sshd (excluded)
	})

	got := listSandboxPortsAt(proc, 10, false, []int{15}, []int{20}, []int{30}, map[int]bool{30: true, 35: true})
	want := []api.Port{
		{Port: 3000, Address: "127.0.0.1", PID: 21, Process: "node"},
		{Port: 8765, Address: "0.0.0.0", PID: 31, Process: "python3"},
		{Port: 9000, Address: "0.0.0.0", PID: 40, Process: "python3"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("listSandboxPortsAt(shared) =\n  %+v\nwant:\n  %+v", got, want)
	}
}

func TestListSandboxPortsCapsAtMaxGuestPorts(t *testing.T) {
	files := map[string]string{
		"1/comm":  "bwrap\n",
		"2/comm":  "wall-init\n",
		"20/comm": "node\n",
	}
	var tcp strings.Builder
	tcp.WriteString(fakeTCPHeader)
	// Insert 100 ports in descending order (2099 down to 2000) to verify both
	// ascending sort and truncation to maxGuestPorts (64).
	for i := 99; i >= 0; i-- {
		port := 2000 + i
		inode := fmt.Sprintf("%d", 50000+i)
		files[fmt.Sprintf("20/fd/%d", 10+i)] = "->socket:[" + inode + "]"
		tcp.WriteString(fakeTCPLine(fmt.Sprintf("0100007F:%04X", port), inode))
	}
	files["net/tcp"] = tcp.String()
	proc := makeFakeProc(t, files)

	got := listSandboxPortsAt(proc, 2, true, nil, []int{20}, nil, nil)
	if len(got) != maxGuestPorts {
		t.Fatalf("len(ports) = %d, want %d", len(got), maxGuestPorts)
	}
	for i, p := range got {
		wantPort := 2000 + i
		if p.Port != wantPort {
			t.Fatalf("ports[%d].Port = %d, want %d", i, p.Port, wantPort)
		}
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) >= 64<<10 {
		t.Fatalf("marshalled ports payload = %d bytes, must stay below 64 KiB", len(raw))
	}
}

func TestExecPGIDPruningAndHardCap(t *testing.T) {
	orig := pgidAliveFunc
	t.Cleanup(func() { pgidAliveFunc = orig })

	alive := map[int]bool{}
	pgidAliveFunc = func(pgid int) bool { return alive[pgid] }

	r := &runner{}

	// Reap removes dead PGIDs immediately and keeps still-alive PGIDs.
	alive[101] = false
	alive[102] = true
	r.mu.Lock()
	r.recordExecPGIDLocked(101)
	r.recordExecPGIDLocked(102)
	r.releaseExecPGIDLocked(101)
	r.releaseExecPGIDLocked(102)
	_, has101 := r.execPGIDs[101]
	_, has102 := r.execPGIDs[102]
	r.mu.Unlock()
	if has101 {
		t.Fatal("dead PGID 101 remained tracked after releaseExecPGIDLocked")
	}
	if !has102 {
		t.Fatal("live PGID 102 was dropped while backgrounded child remained alive")
	}

	// listSandboxPorts prunes PGIDs that died after reap.
	alive[102] = false
	_ = r.listSandboxPorts()
	r.mu.Lock()
	_, has102After := r.execPGIDs[102]
	r.mu.Unlock()
	if has102After {
		t.Fatal("dead PGID 102 remained tracked after listSandboxPorts")
	}

	// Hard cap: recording 300 live PGIDs must never exceed maxExecPGIDs (256)
	// and must evict the oldest PGIDs (1001..1044).
	r.mu.Lock()
	for p := 1001; p <= 1300; p++ {
		alive[p] = true
		r.recordExecPGIDLocked(p)
		if len(r.execPGIDs) > maxExecPGIDs {
			r.mu.Unlock()
			t.Fatalf("len(execPGIDs) = %d > maxExecPGIDs (%d) at pgid %d", len(r.execPGIDs), maxExecPGIDs, p)
		}
	}
	gotLen := len(r.execPGIDs)
	_, hasOldest := r.execPGIDs[1001]
	_, hasCutoffEvicted := r.execPGIDs[1044]
	_, hasCutoffKept := r.execPGIDs[1045]
	_, hasNewest := r.execPGIDs[1300]
	r.mu.Unlock()

	if gotLen != maxExecPGIDs {
		t.Fatalf("len(execPGIDs) = %d, want %d", gotLen, maxExecPGIDs)
	}
	if hasOldest || hasCutoffEvicted {
		t.Fatalf("expected oldest PGIDs (1001, 1044) to be evicted; has1001=%v has1044=%v", hasOldest, hasCutoffEvicted)
	}
	if !hasCutoffKept || !hasNewest {
		t.Fatalf("expected newest PGIDs (1045, 1300) to be kept; has1045=%v has1300=%v", hasCutoffKept, hasNewest)
	}
}
