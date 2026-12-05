//go:build linux

package guest

import (
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// startReaper installs a SIGCHLD orphan reaper when guest init runs as PID 1.
// It inspects /proc for zombie children reparented to PID 1 and only reaps PIDs
// that are not managed exec.Cmd holders, so it never races with cmd.Wait.
func startReaper(isManaged func(pid int) bool) func() {
	if os.Getpid() != 1 {
		return func() {}
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGCHLD)
	return startReaperLoop(ch, func() { signal.Stop(ch) }, func() { reapOrphans(isManaged) })
}

func startReaperLoop(ch <-chan os.Signal, stopSig func(), reap func()) func() {
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		for {
			select {
			case <-ch:
				reap()
			case <-done:
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			if stopSig != nil {
				stopSig()
			}
			close(done)
		})
		<-exited
	}
}

func reapOrphans(isManaged func(pid int) bool) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || isManaged(pid) {
			continue
		}
		if isPID1Zombie(pid) {
			var ws syscall.WaitStatus
			_, _ = syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		}
	}
}

func isPID1Zombie(pid int) bool {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	// Format: "<pid> (<comm>) <state> <ppid> ..."
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 || i+2 >= len(b) {
		return false
	}
	fields := strings.Fields(string(b[i+2:]))
	return len(fields) >= 2 && fields[0] == "Z" && fields[1] == "1"
}
