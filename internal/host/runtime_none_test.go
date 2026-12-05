package host_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
	wallnone "github.com/iamlakshya/simstim/internal/wall/none"
)

func socketRole(t testing.TB, sock string) string {
	t.Helper()
	conn, err := net.DialTimeout("unix", sock, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", sock, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	w := proto.NewWriter(conn)
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic:    proto.Magic,
		Protocol: version.Protocol,
		Version:  version.Version,
		Role:     "client",
	}); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	f, err := proto.Read(bufio.NewReader(conn))
	if err != nil {
		t.Fatalf("read hello: %v", err)
	}
	var h proto.Hello
	if f.Type != proto.THello || json.Unmarshal(f.Payload, &h) != nil {
		t.Fatalf("unexpected hello frame: type=%v payload=%q", f.Type, f.Payload)
	}
	return h.Role
}

type procNode struct {
	pid     int
	ppid    int
	cmdline []string
}

func scanProcTree(rootPID int) []procNode {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	byParent := map[int][]procNode{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		// Format: "<pid> (<comm>) <state> <ppid> ..."
		rp := bytes.LastIndexByte(stat, ')')
		if rp < 0 || rp+2 >= len(stat) {
			continue
		}
		fields := strings.Fields(string(stat[rp+2:]))
		if len(fields) < 2 {
			continue
		}
		ppid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		rawCmd, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		var args []string
		for _, part := range bytes.Split(bytes.TrimRight(rawCmd, "\x00"), []byte{0}) {
			if len(part) > 0 {
				args = append(args, string(part))
			}
		}
		byParent[ppid] = append(byParent[ppid], procNode{pid: pid, ppid: ppid, cmdline: args})
	}
	var out []procNode
	queue := []int{rootPID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range byParent[cur] {
			out = append(out, child)
			queue = append(queue, child.pid)
		}
	}
	return out
}

func readNamespaces(t *testing.T, pid int) map[string]string {
	t.Helper()
	dir := filepath.Join("/proc", strconv.Itoa(pid), "ns")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	ns := make(map[string]string, len(entries))
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("readlink %s/%s: %v", dir, e.Name(), err)
		}
		ns[e.Name()] = target
	}
	return ns
}

// Spec 21.6: the none driver runs on the supervisor's path, shares every
// namespace of the supervisor (from /proc/<pid>/ns/*), starts no egress
// process, and places guest sockets in $XDG_RUNTIME_DIR/<name>/g/<id>/ (0700).
func TestNoneDriverSupervisorNamespacesAndNoEgress(t *testing.T) {
	hosttest.New(t)
	s := start(t, "none-ns", "/bin/sh", "-c", "echo NS_READY; exec sleep 60")
	waitOutput(t, s.ID, "NS_READY")

	m := live(t, s.ID)
	if m.Wall == nil || m.Wall.Level != api.LevelNone || m.Wall.Driver != wallnone.DriverName {
		t.Fatalf("wall = %+v, want level=none driver=none", m.Wall)
	}
	if m.Status.Claimed {
		t.Errorf("status.claimed = true, want false for none driver")
	}
	if role := socketRole(t, paths.Socket(s.ID)); role != "supervisor" {
		t.Fatalf("session socket role = %q, want supervisor", role)
	}
	gdir := paths.GuestRuntimeDir(s.ID)
	if st, err := os.Stat(gdir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("guest runtime dir %s: %v, %v", gdir, st, err)
	}
	if st, err := os.Stat(paths.GuestHookSocket(s.ID)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("guest hook socket: %v, %v", st, err)
	}
	if _, err := os.Stat(paths.HookSocket(s.ID)); !os.IsNotExist(err) {
		t.Fatalf("legacy host hook socket should not exist for none driver: %v", err)
	}

	if runtime.GOOS != "linux" {
		return
	}
	supPID := m.Run.HolderPID
	var initNode *procNode
	hosttest.WaitFor(t, 5*time.Second, "wall-init child of supervisor", func() bool {
		for _, node := range scanProcTree(supPID) {
			if slices.Contains(node.cmdline, "wall-init") && slices.Contains(node.cmdline, wallnone.DriverName) {
				cp := node
				initNode = &cp
				return true
			}
		}
		return false
	})

	// Every /proc/<pid>/ns/* entry must match the supervisor identically.
	supNS := readNamespaces(t, supPID)
	initNS := readNamespaces(t, initNode.pid)
	if len(supNS) == 0 {
		t.Fatal("supervisor /proc/<pid>/ns/ was empty")
	}
	if len(initNS) != len(supNS) {
		t.Fatalf("namespace count mismatch: supervisor=%v wall-init=%v", supNS, initNS)
	}
	for k, want := range supNS {
		if got := initNS[k]; got != want {
			t.Errorf("namespace %s differs: supervisor=%s wall-init=%s", k, want, got)
		}
	}

	// No egress process may exist anywhere under the supervisor.
	for _, node := range scanProcTree(supPID) {
		if slices.Contains(node.cmdline, "egress") {
			t.Fatalf("unexpected egress process under none supervisor: pid=%d cmdline=%v", node.pid, node.cmdline)
		}
	}
}

// Spec 21.6: the attach fixtures prove that output bytes pass through the
// supervisor, internal/link and guest init unchanged on the none driver.
func TestNoneDriverAttachFixturesByteExact(t *testing.T) {
	hosttest.New(t)
	rawMeta, err := os.ReadFile(filepath.Join("testdata", "vt", "fixtures.json"))
	if err != nil {
		t.Fatalf("read fixtures.json: %v", err)
	}
	var fixtures []struct {
		Name string `json:"name"`
		Cols int    `json:"cols"`
		Rows int    `json:"rows"`
	}
	if err := json.Unmarshal(rawMeta, &fixtures); err != nil {
		t.Fatalf("decode fixtures.json: %v", err)
	}
	if len(fixtures) == 0 {
		t.Fatal("no fixtures found")
	}

	for _, fx := range fixtures {
		t.Run(fx.Name, func(t *testing.T) {
			binPath, err := filepath.Abs(filepath.Join("testdata", "vt", fx.Name+".bin"))
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(binPath)
			if err != nil {
				t.Fatalf("read %s: %v", binPath, err)
			}
			const startMark = "FX_BEGIN_9911\n"
			const endMark = "\nFX_END_9911"
			cmd := fmt.Sprintf("stty raw -echo; printf 'READY\\n'; head -c 1 >/dev/null; printf '%s'; cat %q; printf '%s'; exec sleep 60",
				startMark, binPath, endMark)
			s, err := host.New(host.NewArgs{
				Name: "fx-" + fx.Name,
				Cwd:  "~",
				Argv: []string{"/bin/sh", "-c", cmd},
				Cols: fx.Cols,
				Rows: fx.Rows,
			})
			if err != nil {
				t.Fatalf("new %s: %v", fx.Name, err)
			}
			waitOutput(t, s.ID, "READY")

			b := newRawBridge(t)
			a := b.attach(s.ID, -1, fx.Cols, fx.Rows)
			if a.Walled {
				t.Errorf("attached.walled = true, want false for none driver")
			}
			b.output(0, "READY")
			b.send(proto.TInput, []byte("g"))

			var got bytes.Buffer
			deadline := time.After(15 * time.Second)
			for !bytes.Contains(got.Bytes(), []byte(endMark)) {
				select {
				case f, ok := <-b.frames:
					if !ok {
						t.Fatalf("bridge closed early after %d bytes", got.Len())
					}
					if f.Type == proto.TOutput {
						if _, data, err := proto.DecodeOutput(f.Payload); err == nil {
							got.Write(data)
						}
					}
				case <-deadline:
					t.Fatalf("timed out waiting for %s after %d bytes", endMark, got.Len())
				}
			}

			raw := got.Bytes()
			i := bytes.Index(raw, []byte(startMark))
			j := bytes.LastIndex(raw, []byte(endMark))
			if i < 0 || j < 0 || j < i+len(startMark) {
				t.Fatalf("markers missing in %d bytes", len(raw))
			}
			payload := raw[i+len(startMark) : j]
			if !bytes.Equal(payload, want) {
				t.Fatalf("fixture %s bytes changed: got %d bytes, want %d bytes", fx.Name, len(payload), len(want))
			}
		})
	}
}

// Spec 21.6: env and exposed secrets pass verbatim with no proxy/BROWSER
// overrides, and shell (6.11) runs as a child session through the supervisor.
func TestNoneDriverEnvSecretsShellAndStop(t *testing.T) {
	hosttest.New(t)
	t.Setenv("SSH_AUTH_SOCK", "/tmp/fake-ssh-agent.sock")
	s, err := host.New(host.NewArgs{
		Name: "none-env",
		Cwd:  "~",
		Argv: []string{"/bin/sh", "-c", "printf 'SSH=%s SEC=%s USR=%s PXY=%s BRW=%s\\n' \"$SSH_AUTH_SOCK\" \"$NONE_SECRET\" \"$NONE_VAR\" \"$HTTP_PROXY\" \"$BROWSER\"; exec sleep 60"},
		Env:  map[string]string{"NONE_VAR": "kept-value"},
		Secrets: map[string]api.Secret{
			"NONE_SECRET": "exposed-secret-42",
		},
		Cols: 80,
		Rows: 24,
	})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	waitOutput(t, s.ID, "SSH=/tmp/fake-ssh-agent.sock SEC=exposed-secret-42 USR=kept-value PXY= BRW=")

	// shell (--in) spawns a child session inside the same none supervisor.
	child, err := host.New(host.NewArgs{
		In:    s.ID,
		Agent: "shell",
		Cols:  80,
		Rows:  24,
	})
	if err != nil {
		t.Fatalf("spawn shell in none session: %v", err)
	}
	if child.SandboxOf != s.ID || child.Wall == nil || child.Wall.Driver != wallnone.DriverName {
		t.Fatalf("child = %+v", child)
	}
	send(t, child.ID, "echo CHILD_OK_$((20+22))")
	waitOutput(t, child.ID, "CHILD_OK_42")

	// Deleting the child leaves the primary running.
	if res, err := host.Delete(child.ID); err != nil || !res.Deleted {
		t.Fatalf("delete child = %+v, %v", res, err)
	}
	if live(t, s.ID).Run.HolderPID == 0 {
		t.Fatal("primary died after deleting child shell")
	}

	// Stopping the primary stops both primary and any remaining child cleanly.
	child2, err := host.New(host.NewArgs{In: s.ID, Agent: "shell", Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("spawn second child: %v", err)
	}
	if _, err := host.Stop(api.StopArgs{ID: s.ID}); err != nil {
		t.Fatalf("stop primary: %v", err)
	}
	hosttest.WaitFor(t, 5*time.Second, "primary and child stopped", func() bool {
		pm, err1 := host.LoadManifest(s.ID)
		cm, err2 := host.LoadManifest(child2.ID)
		return err1 == nil && err2 == nil && pm.Status.State == host.StateStopped && cm.Status.State == host.StateStopped
	})
}

// Spec 21.6: a pre-P6.3 unwalled session (Wall == nil) upgrades onto the none
// supervisor path when restore runs after a reboot.
func TestNoneDriverRestoreUpgradesLegacySession(t *testing.T) {
	h := hosttest.New(t)
	const id = "legc2345"
	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "legacy-unwalled",
		Cwd:       h.Home,
		CreatedAt: time.Now().UTC().Add(-time.Hour),
		Agent: host.AgentInfo{
			Kind: "shell",
			Argv: []string{"/bin/sh", "-c", "echo LEGACY_UPGRADED; exec sleep 60"},
		},
		Env: []string{
			"HOME=" + h.Home,
			"PATH=" + os.Getenv("PATH"),
			brand.Env("SESSION") + "=" + id,
			brand.Env("HOOK_SOCK") + "=" + paths.HookSocket(id),
		},
		Term:    host.TermInfo{Cols: 80, Rows: 24},
		Restart: host.Restart{Policy: "resume", MaxAttempts: 3},
		Run:     host.Runtime{BootID: "previous-boot", Socket: paths.Socket(id)},
		Status:  host.Status{State: host.StateWorking},
		// Wall intentionally nil (pre-P6.3 direct-holder manifest).
	}
	if err := m.Save(); err != nil {
		t.Fatalf("save legacy manifest: %v", err)
	}

	res := host.Restore(false)
	if len(res) != 1 || res[0].ID != id || res[0].Action != "restored" {
		t.Fatalf("restore = %+v", res)
	}
	got := live(t, id)
	if got.Wall == nil || got.Wall.Level != api.LevelNone || got.Wall.Driver != wallnone.DriverName {
		t.Fatalf("restored wall = %+v, want none driver", got.Wall)
	}
	if role := socketRole(t, paths.Socket(id)); role != "supervisor" {
		t.Fatalf("restored socket role = %q, want supervisor", role)
	}
	if _, err := os.Stat(paths.GuestHookSocket(id)); err != nil {
		t.Fatalf("guest hook socket missing after restore: %v", err)
	}
	wantHookEnv := brand.Env("HOOK_SOCK") + "=" + paths.GuestHookSocket(id)
	if !slices.Contains(got.Env, wantHookEnv) {
		t.Errorf("restored env missing %q: %v", wantHookEnv, got.Env)
	}
	send(t, id, "echo RESTORED_SUP_OK")
	waitOutput(t, id, "RESTORED_SUP_OK")
}

// startLegacyDirectHolder starts an old-path unwalled session (direct holder,
// Wall == nil, no supervisor or link) for apples-to-apples benchmarking.
func startLegacyDirectHolder(tb testing.TB, home, id string, argv []string) {
	tb.Helper()
	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "direct-" + id,
		Cwd:       home,
		CreatedAt: time.Now().UTC(),
		Agent: host.AgentInfo{
			Kind: "custom",
			Argv: argv,
		},
		Env: []string{
			"HOME=" + home,
			"PATH=" + os.Getenv("PATH"),
			"TERM=xterm-256color",
			brand.Env("SESSION") + "=" + id,
			brand.Env("HOOK_SOCK") + "=" + paths.HookSocket(id),
		},
		Term:    host.TermInfo{Cols: 80, Rows: 24},
		Restart: host.Restart{Policy: "never"},
		Run:     host.Runtime{BootID: host.BootID(), Socket: paths.Socket(id)},
		Status:  host.Status{State: host.StateStarting},
	}
	if err := m.Save(); err != nil {
		tb.Fatalf("save direct manifest: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		tb.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "holder", id)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		tb.Fatalf("start direct holder: %v", err)
	}
	tb.Cleanup(func() {
		_, _ = host.Delete(id)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := host.HolderRequest(id, "info", nil, time.Second); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if role := socketRole(tb, paths.Socket(id)); role != "holder" {
		tb.Fatalf("direct holder socket role = %q, want holder", role)
	}
}

type keyBenchStats struct {
	count  int
	p50    time.Duration
	p99    time.Duration
	rttP50 time.Duration
	rttP99 time.Duration
}

func percentile(sorted []time.Duration, pct int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := (len(sorted)*pct+99)/100 - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// measureKeyToPTY sends warmup+keys single-byte keys over a traced bridge
// attach and returns bridge-read-to-PTY-write percentiles (spec 12) and echo
// RTT percentiles.
func measureKeyToPTY(tb testing.TB, id, traceID string, warmup, keys int) keyBenchStats {
	tb.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := host.RunBridge(inR, outW)
		_ = outW.CloseWithError(io.EOF)
		done <- err
	}()
	w := proto.NewWriter(inW)
	r := bufio.NewReaderSize(outR, 64<<10)
	defer func() {
		_ = inW.Close()
		_ = outR.Close()
		<-done
	}()

	if err := w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "client"}); err != nil {
		tb.Fatal(err)
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		tb.Fatalf("bridge hello: %v, %v", f.Type, err)
	}
	if err := w.WriteJSON(proto.TAttach, proto.Attach{Session: id, Cols: 80, Rows: 24, LastOffset: -1, Trace: traceID}); err != nil {
		tb.Fatal(err)
	}
	for {
		f, err := proto.Read(r)
		if err != nil {
			tb.Fatalf("wait attached: %v", err)
		}
		if f.Type == proto.TAttached {
			break
		}
	}
	// Drain initial "READY" output.
	var initBuf bytes.Buffer
	for !bytes.Contains(initBuf.Bytes(), []byte("READY")) {
		f, err := proto.Read(r)
		if err != nil {
			tb.Fatalf("wait READY: %v", err)
		}
		if f.Type == proto.TOutput {
			if _, data, err := proto.DecodeOutput(f.Payload); err == nil {
				initBuf.Write(data)
			}
		}
	}

	rtts := make([]time.Duration, 0, keys)
	total := warmup + keys
	for i := range total {
		ch := byte('a' + (i % 26))
		t0 := time.Now()
		if err := w.Write(proto.TInput, []byte{ch}); err != nil {
			tb.Fatalf("write key %d: %v", i, err)
		}
		for {
			f, err := proto.Read(r)
			if err != nil {
				tb.Fatalf("read echo %d: %v", i, err)
			}
			if f.Type == proto.TOutput {
				if _, data, err := proto.DecodeOutput(f.Payload); err == nil && bytes.IndexByte(data, ch) >= 0 {
					break
				}
			}
		}
		if i >= warmup {
			rtts = append(rtts, time.Since(t0))
		}
	}

	_ = w.Write(proto.TDetach, nil)
	// Wait for the holder to flush and close debug.jsonl.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(paths.HolderLog(id))
		if err == nil && bytes.Contains(b, []byte("debug trace off")) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	raw, err := os.ReadFile(paths.DebugTrace(id))
	if err != nil {
		tb.Fatalf("read debug trace %s: %v", id, err)
	}
	var hostDur []time.Duration
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		var rec diag.Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			tb.Fatalf("parse trace line: %v", err)
		}
		if rec.Ev == "key" && rec.Trace == traceID {
			if rec.Bridge <= 0 || rec.T < rec.Bridge {
				tb.Fatalf("invalid key trace record: %+v", rec)
			}
			hostDur = append(hostDur, time.Duration(rec.T-rec.Bridge))
		}
	}
	if len(hostDur) < total {
		tb.Fatalf("got %d traced keys, want %d", len(hostDur), total)
	}
	hostDur = hostDur[len(hostDur)-keys:]
	slices.Sort(hostDur)
	slices.Sort(rtts)
	return keyBenchStats{
		count:  len(hostDur),
		p50:    percentile(hostDur, 50),
		p99:    percentile(hostDur, 99),
		rttP50: percentile(rtts, 50),
		rttP99: percentile(rtts, 99),
	}
}

// Spec 21.6 & Spec 12: 1,000-key key-to-PTY benchmark comparing the new none
// supervisor path against the old direct-holder path.
func TestNoneDriverKeyToPTYBenchmark(t *testing.T) {
	h := hosttest.New(t)
	echoArgv := []string{"/bin/sh", "-c", "stty raw -echo; printf READY; exec cat"}

	const directID = "oldb2345"
	startLegacyDirectHolder(t, h.Home, directID, echoArgv)

	noneSess, err := host.New(host.NewArgs{
		Name: "none-bench",
		Cwd:  "~",
		Argv: echoArgv,
		Cols: 80,
		Rows: 24,
	})
	if err != nil {
		t.Fatalf("new none bench session: %v", err)
	}
	waitOutput(t, noneSess.ID, "READY")

	const warmup = 20
	const keys = 1000
	direct := measureKeyToPTY(t, directID, "direct.1", warmup, keys)
	newPath := measureKeyToPTY(t, noneSess.ID, "none.1", warmup, keys)

	deltaP50 := newPath.p50 - direct.p50
	deltaP99 := newPath.p99 - direct.p99
	t.Logf("key-to-PTY (%d keys): direct p50=%v p99=%v (rtt p50=%v p99=%v) | none p50=%v p99=%v (rtt p50=%v p99=%v) | delta p50=%v p99=%v",
		keys, direct.p50, direct.p99, direct.rttP50, direct.rttP99,
		newPath.p50, newPath.p99, newPath.rttP50, newPath.rttP99,
		deltaP50, deltaP99)

	if direct.count != keys || newPath.count != keys {
		t.Fatalf("sample count mismatch: direct=%d none=%d want=%d", direct.count, newPath.count, keys)
	}
}

func BenchmarkNoneDriverKeyToPTY(b *testing.B) {
	echoArgv := []string{"/bin/sh", "-c", "stty raw -echo; printf READY; exec cat"}
	b.Run("direct", func(b *testing.B) {
		dir := b.TempDir()
		home := filepath.Join(dir, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			b.Fatal(err)
		}
		b.Setenv("HOME", home)
		b.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "cfg"))
		b.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
		b.Setenv("XDG_DATA_HOME", filepath.Join(dir, "data"))
		b.Setenv("XDG_RUNTIME_DIR", filepath.Join(dir, "run"))
		const id = "bdir2345"
		startLegacyDirectHolder(b, home, id, echoArgv)
		b.ResetTimer()
		stats := measureKeyToPTY(b, id, "bdir.1", 10, max(b.N, 1))
		b.StopTimer()
		b.ReportMetric(float64(stats.p50.Microseconds()), "p50_us")
		b.ReportMetric(float64(stats.p99.Microseconds()), "p99_us")
	})
	b.Run("none", func(b *testing.B) {
		dir := b.TempDir()
		home := filepath.Join(dir, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			b.Fatal(err)
		}
		b.Setenv("HOME", home)
		b.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "cfg"))
		b.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
		b.Setenv("XDG_DATA_HOME", filepath.Join(dir, "data"))
		b.Setenv("XDG_RUNTIME_DIR", filepath.Join(dir, "run"))
		exe, err := os.Executable()
		if err != nil {
			b.Fatal(err)
		}
		defer host.SetExecutable(exe)()
		s, err := host.New(host.NewArgs{Name: "bnone", Cwd: "~", Argv: echoArgv, Cols: 80, Rows: 24})
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _, _ = host.Delete(s.ID) })
		b.ResetTimer()
		stats := measureKeyToPTY(b, s.ID, "bnone.1", 10, max(b.N, 1))
		b.StopTimer()
		b.ReportMetric(float64(stats.p50.Microseconds()), "p50_us")
		b.ReportMetric(float64(stats.p99.Microseconds()), "p99_us")
	})
}
