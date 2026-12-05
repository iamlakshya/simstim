package host

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

// Port is a TCP port a session's processes listen on.
type Port = api.Port

// sessionPIDs returns the processes of this holder's session: its own systemd
// unit's cgroup v2 when present, falling back to the agent and its descendants
// on cgroup v1/hybrid hosts or when /proc/self/cgroup or cgroup.procs cannot
// be read. A missing cgroup v2 directory (ENOENT) returns nil.
func sessionPIDs(unit bool, agentPID int) []int {
	if !unit {
		return descendants(agentPID)
	}
	b, err := os.ReadFile(filepath.Join(procRoot, "self", "cgroup"))
	if err != nil {
		return descendants(agentPID)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok && rest != "" && rest != "/" {
			procs, err := os.ReadFile(filepath.Join(cgroupRoot, rest, "cgroup.procs")) //nolint:gosec // G703: rest is the kernel's own cgroup path, from /proc/self/cgroup
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return nil
				}
				return descendants(agentPID)
			}
			var pids []int
			for _, f := range strings.Fields(string(procs)) {
				if n, err := strconv.Atoi(f); err == nil && n != os.Getpid() {
					pids = append(pids, n)
				}
			}
			return pids
		}
	}
	return descendants(agentPID)
}

// listeningPorts finds TCP listening sockets that belong to the given processes.
func listeningPorts(pids []int) []Port {
	return ListeningPortsAt(procRoot, pids)
}

// ListeningPortsAt finds TCP listening sockets in proc (normally "/proc") that
// belong to the given processes.
func ListeningPortsAt(proc string, pids []int) []Port {
	owner := map[string]int{} // socket inode -> pid
	for _, pid := range pids {
		fds, err := os.ReadDir(fmt.Sprintf("%s/%d/fd", proc, pid))
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(fmt.Sprintf("%s/%d/fd/%s", proc, pid, fd.Name()))
			if err != nil {
				continue
			}
			if inode, ok := strings.CutPrefix(link, "socket:["); ok {
				owner[strings.TrimSuffix(inode, "]")] = pid
			}
		}
	}
	seen := map[int]bool{}
	var out []Port
	for _, file := range []string{proc + "/net/tcp", proc + "/net/tcp6"} {
		f, err := os.Open(file)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 10 || fl[3] != "0A" { // 0A = LISTEN
				continue
			}
			pid, ok := owner[fl[9]]
			if !ok {
				continue
			}
			addr, port := parseHexAddr(fl[1])
			if port == 0 || seen[port] {
				continue
			}
			seen[port] = true
			comm, _ := os.ReadFile(fmt.Sprintf("%s/%d/comm", proc, pid))
			out = append(out, Port{Port: port, Address: addr, PID: pid, Process: strings.TrimSpace(string(comm))})
		}
		f.Close()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// ProcPIDsAt returns every numeric PID in proc (normally "/proc") except those
// marked true in exclude, sorted ascending.
func ProcPIDsAt(proc string, exclude map[int]bool) []int {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		n, err := strconv.Atoi(e.Name())
		if err != nil || n <= 0 || exclude[n] {
			continue
		}
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

// parseHexAddr parses /proc/net/tcp's "0100007F:0BB8" (little-endian words).
func parseHexAddr(s string) (string, int) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return "", 0
	}
	raw, err := hex.DecodeString(h)
	if err != nil {
		return "", int(port)
	}
	for i := 0; i+4 <= len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return net.IP(raw).String(), int(port)
}

// descendants returns pid and all its descendants.
func descendants(pid int) []int {
	return DescendantsAndPGIDsAt(procRoot, []int{pid}, nil)
}

// DescendantsAndPGIDsAt returns roots, all of their descendants, and any
// process whose PGID appears in pgids, read from proc (normally "/proc").
func DescendantsAndPGIDsAt(proc string, roots []int, pgids map[int]bool) []int {
	children := map[int][]int{}
	var pgidMatches []int
	entries, _ := os.ReadDir(proc)
	for _, e := range entries {
		n, err := strconv.Atoi(e.Name())
		if err != nil || n <= 0 {
			continue
		}
		pp, pgid, ok := readProcStatPPIDAndPGID(fmt.Sprintf("%s/%d/stat", proc, n))
		if !ok {
			continue
		}
		children[pp] = append(children[pp], n)
		if len(pgids) > 0 && pgids[pgid] {
			pgidMatches = append(pgidMatches, n)
		}
	}
	seen := make(map[int]bool, len(roots)+len(pgidMatches))
	out := make([]int, 0, len(roots)+len(pgidMatches))
	add := func(pid int) {
		if pid > 0 && !seen[pid] {
			seen[pid] = true
			out = append(out, pid)
		}
	}
	for _, r := range roots {
		add(r)
	}
	for _, p := range pgidMatches {
		add(p)
	}
	for head := 0; head < len(out); {
		cur := out[head]
		head++
		for _, c := range children[cur] {
			add(c)
		}
	}
	return out
}

func readProcStatPPIDAndPGID(statPath string) (ppid, pgid int, ok bool) {
	b, err := os.ReadFile(statPath)
	if err != nil {
		return 0, 0, false
	}
	// The parent PID and PGID are the second and third fields after the
	// command name, which is wrapped in parentheses.
	i := strings.LastIndexByte(string(b), ')')
	if i <= 0 {
		return 0, 0, false
	}
	f := strings.Fields(string(b)[i+1:])
	if len(f) < 2 {
		return 0, 0, false
	}
	pp, err := strconv.Atoi(f[1])
	if err != nil {
		return 0, 0, false
	}
	if len(f) > 2 {
		pgid, _ = strconv.Atoi(f[2])
	}
	return pp, pgid, true
}
