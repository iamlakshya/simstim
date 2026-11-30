package guest

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
)

const (
	portDialTimeout = 3 * time.Second
	maxExecPGIDs    = 256
	// maxGuestPorts matches supervisor.MaxClaimPorts so a ctl "ports" response
	// stays well below MaxCtlEventBytes (64 KiB) even if an agent opens
	// hundreds of listening sockets.
	maxGuestPorts = 64
)

// pgidAliveFunc checks whether any process still belongs to a PGID; tests may
// swap it to exercise shared-PIDNS pruning and cap eviction deterministically.
var pgidAliveFunc = pgidAlive

func (r *runner) isIsolatedPIDNS() bool {
	if r.opts.WallNone {
		return false
	}
	return r.opts.MicroVM || r.opts.IsolatedPIDNS || os.Getpid() == 1
}

// recordExecPGIDLocked remembers an exec command's process group ID when
// wall-init shares the host PID namespace (the test-only plain driver), so
// ports discovery can still find backgrounded exec listeners without scanning
// unrelated host processes. Caller holds r.mu.
func (r *runner) recordExecPGIDLocked(pgid int) {
	if pgid <= 1 || r.isIsolatedPIDNS() {
		return
	}
	if r.execPGIDs == nil {
		r.execPGIDs = map[int]uint64{}
	}
	if _, exists := r.execPGIDs[pgid]; exists {
		r.execPGIDSeq++
		r.execPGIDs[pgid] = r.execPGIDSeq
		return
	}
	if len(r.execPGIDs) >= maxExecPGIDs {
		r.pruneExecPGIDsLocked()
	}
	for len(r.execPGIDs) >= maxExecPGIDs {
		oldestPGID := 0
		var oldestSeq uint64
		for p, seq := range r.execPGIDs {
			if oldestPGID == 0 || seq < oldestSeq {
				oldestPGID, oldestSeq = p, seq
			}
		}
		if oldestPGID == 0 {
			break
		}
		delete(r.execPGIDs, oldestPGID)
	}
	r.execPGIDSeq++
	r.execPGIDs[pgid] = r.execPGIDSeq
}

// releaseExecPGIDLocked drops pgid once its process group has no remaining live
// members, preventing stale PGIDs from matching recycled host PIDs.
// Caller holds r.mu.
func (r *runner) releaseExecPGIDLocked(pgid int) {
	if len(r.execPGIDs) == 0 {
		return
	}
	if _, ok := r.execPGIDs[pgid]; ok && !pgidAliveFunc(pgid) {
		delete(r.execPGIDs, pgid)
	}
}

func (r *runner) pruneExecPGIDsLocked() {
	for p := range r.execPGIDs {
		if !pgidAliveFunc(p) {
			delete(r.execPGIDs, p)
		}
	}
}

// listSandboxPorts returns all listening TCP ports owned by processes inside
// this sandbox (agents, spawned sessions, exec/ssh-proxy commands and their
// backgrounded children), excluding wall-init's own internal loopback services
// and guest holder processes.
func (r *runner) listSandboxPorts() []api.Port {
	r.mu.Lock()
	holderPIDs := make([]int, 0, len(r.holders))
	agentPIDs := make([]int, 0, len(r.holders))
	holderSet := make(map[int]bool, len(r.holders))
	for _, mh := range r.holders {
		if mh.cmd != nil && mh.cmd.Process != nil && mh.cmd.Process.Pid > 0 {
			holderPIDs = append(holderPIDs, mh.cmd.Process.Pid)
			holderSet[mh.cmd.Process.Pid] = true
		}
		if mh.agentPID > 0 {
			agentPIDs = append(agentPIDs, mh.agentPID)
		}
	}
	var execPIDs []int
	for pid := range r.managed {
		if pid > 0 && !holderSet[pid] {
			execPIDs = append(execPIDs, pid)
		}
	}
	r.pruneExecPGIDsLocked()
	var execPGIDs map[int]bool
	if len(r.execPGIDs) > 0 {
		execPGIDs = make(map[int]bool, len(r.execPGIDs))
		for p := range r.execPGIDs {
			execPGIDs[p] = true
		}
	}
	isolated := r.isIsolatedPIDNS()
	r.mu.Unlock()

	return listSandboxPortsAt("/proc", os.Getpid(), isolated, holderPIDs, agentPIDs, execPIDs, execPGIDs)
}

func listSandboxPortsAt(proc string, selfPID int, isolatedPIDNS bool, holderPIDs, agentPIDs, execPIDs []int, execPGIDs map[int]bool) []api.Port {
	exclude := map[int]bool{1: true, selfPID: true}
	for _, pid := range holderPIDs {
		exclude[pid] = true
	}
	var pids []int
	if isolatedPIDNS {
		pids = host.ProcPIDsAt(proc, exclude)
	} else {
		roots := make([]int, 0, len(agentPIDs)+len(execPIDs))
		roots = append(roots, agentPIDs...)
		roots = append(roots, execPIDs...)
		for _, pid := range host.DescendantsAndPGIDsAt(proc, roots, execPGIDs) {
			if !exclude[pid] {
				pids = append(pids, pid)
			}
		}
	}
	ports := host.ListeningPortsAt(proc, pids)
	if ports == nil {
		return []api.Port{}
	}
	if len(ports) > maxGuestPorts {
		ports = ports[:maxGuestPorts]
	}
	return ports
}

// servePort relays one link.KindPort stream to a listening TCP port on the
// guest's own loopback interface (127.0.0.1, falling back to ::1).
func (r *runner) servePort(ctx context.Context, st *link.Stream) {
	defer st.Close()
	var hdr PortHeader
	if err := st.Header(&hdr); err != nil || hdr.Port < 1 || hdr.Port > 65535 {
		return
	}
	conn, err := dialLoopbackPort(ctx, hdr.Port)
	if err != nil {
		return
	}
	defer conn.Close()

	// Tear down the TCP connection promptly if guest init shuts down.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyOneWay(conn, st)
	}()
	go func() {
		defer wg.Done()
		copyOneWay(st, conn)
	}()
	wg.Wait()
}

func dialLoopbackPort(ctx context.Context, port int) (net.Conn, error) {
	d := net.Dialer{Timeout: portDialTimeout}
	conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err == nil {
		return conn, nil
	}
	conn6, err6 := d.DialContext(ctx, "tcp", fmt.Sprintf("[::1]:%d", port))
	if err6 == nil {
		return conn6, nil
	}
	return nil, fmt.Errorf("dial guest port %d: %w", port, err)
}
