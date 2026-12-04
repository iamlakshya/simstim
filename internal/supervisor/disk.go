package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

const (
	// defaultDiskFreePercent is the minimum free filesystem percentage required
	// under the session folder before the supervisor stops the sandbox (spec 17.1,
	// question 101).
	defaultDiskFreePercent = 5

	diskWalkBatchSize   = 256
	diskWalkMaxEntries  = 200_000
	diskWalkMaxDuration = 2 * time.Second
)

// DefaultDiskUsageFunc reads available and total filesystem bytes when
// Options.DiskUsageFunc is nil. Production leaves this as host.DiskUsage;
// test harnesses (such as hosttest) override it so tests never trip the real
// 5% disk_full guard on a nearly full developer machine unless a test supplies
// its own Options.DiskUsageFunc.
var DefaultDiskUsageFunc = host.DiskUsage

func (s *Supervisor) diskUsage(path string) (avail, total int64, ok bool) {
	if s.opt.DiskUsageFunc != nil {
		return s.opt.DiskUsageFunc(path)
	}
	if DefaultDiskUsageFunc != nil {
		return DefaultDiskUsageFunc(path)
	}
	return host.DiskUsage(path)
}

// checkDisk enforces the soft disk_max cap and the 5% host free-space floor
// on walled sessions (spec 17.1). Called periodically from tickLoop.
func (s *Supervisor) checkDisk(now time.Time) {
	if s.isWallNone() {
		return
	}
	interval := s.opt.DiskCheckInterval
	if interval <= 0 {
		interval = time.Minute
	}
	if !s.lastDiskCheck.IsZero() && now.Sub(s.lastDiskCheck) < interval {
		return
	}
	s.lastDiskCheck = now

	s.mu.Lock()
	if s.ended || s.stopping || s.pausing {
		s.mu.Unlock()
		return
	}
	diskMax := s.m.Limits.DiskMax
	isMicroVM := s.m.Wall != nil && isMicroVMDriver(s.m.Wall.Driver)
	ownAccount := s.m.Wall != nil && s.m.Wall.OwnAccount
	s.mu.Unlock()

	sessDir := paths.SessionDir(s.id)
	if diskMax > 0 && s.checkSessionDiskMax(sessDir, diskMax, isMicroVM, ownAccount) {
		return
	}

	minPct := s.opt.DiskFreePercent
	if minPct <= 0 {
		minPct = defaultDiskFreePercent
	}
	checkFree := func(dir string) bool {
		if avail, total, ok := s.diskUsage(dir); ok && total > 0 && avail*100 < total*int64(minPct) {
			detail := fmt.Sprintf("host filesystem has %d%% free space (below %d%%)", avail*100/total, minPct)
			s.triggerDiskFull(detail)
			return false
		}
		return true
	}
	if !checkFree(sessDir) {
		return
	}
	if isMicroVM && ownAccount {
		slotDir := filepath.Dir(host.SlotSessionDiskPath(s.id))
		if _, err := os.Stat(slotDir); err == nil {
			_ = checkFree(slotDir)
		}
	}
}

func (s *Supervisor) checkSessionDiskMax(sessDir string, diskMax int64, isMicroVM, ownAccount bool) bool {
	// On a microvm, disk.img (or /var/lib/<brand>/vms/<id>/session.disk for
	// separate-account microVMs) is a sparse ext4 image whose hard cap is
	// disk_max (the guest gets ENOSPC when full); measure real allocated
	// blocks (matching `du`) rather than apparent sparse size (spec 17.1).
	if isMicroVM {
		diskPath := paths.SessionDisk(s.id)
		if ownAccount {
			diskPath = host.SlotSessionDiskPath(s.id)
		}
		if alloc, err := microvm.SessionDiskAllocatedBytes(diskPath); err == nil && alloc > diskMax {
			s.triggerDiskFull(fmt.Sprintf("session disk allocated %d bytes, above disk_max %d bytes", alloc, diskMax))
			return true
		}
		return false
	}
	used, budgetHit, err := dirSizeBounded(sessDir, diskMax, s.doneCh, diskWalkMaxEntries, diskWalkMaxDuration)
	if used > diskMax {
		s.triggerDiskFull(fmt.Sprintf("session used %d bytes, above disk_max %d bytes", used, diskMax))
		return true
	}
	s.reportDiskWalkOutcome(sessDir, used, budgetHit, err)
	return false
}

func (s *Supervisor) reportDiskWalkOutcome(sessDir string, used int64, budgetHit bool, err error) {
	if err != nil && !errors.Is(err, context.Canceled) {
		if s.log != nil {
			s.log.Warn("could not measure session disk usage", "dir", sessDir, "counted_bytes", used, "err", err)
		}
		if s.audit != nil {
			s.audit.Record(AuditEntry{
				Event:   "disk_check_failed",
				Session: s.id,
				Detail:  api.CleanText(fmt.Sprintf("could not measure session disk usage: %v", err), maxDetailRunes),
			})
		}
		return
	}
	if budgetHit && s.log != nil {
		s.log.Warn("session disk usage check hit traversal budget", "dir", sessDir, "counted_bytes", used)
	}
}

func (s *Supervisor) triggerDiskFull(detail string) {
	s.log.Warn("stopping sandbox: disk_full", "detail", detail)
	s.audit.Record(AuditEntry{Event: "disk_full", Session: s.id, Detail: detail})
	s.mu.Lock()
	s.alertEvent(alerts.DiskFull)
	s.mu.Unlock()
	s.requestStopKind(stopKindDiskFull, "disk_full: "+detail, true)
}

type diskWalkOutcome uint8

const (
	walkContinue diskWalkOutcome = iota
	walkExceeded
	walkBudgetHit
	walkCanceled
)

type diskWalker struct {
	limit      int64
	done       <-chan struct{}
	maxEntries int
	deadline   time.Time
	total      int64
	entries    int
	stack      []string
	firstErr   error
}

// dirSizeBounded sums regular file sizes under root using bounded ReadDir
// batches, stopping immediately when total exceeds limit, done closes, or the
// entry/time budget expires. Vanished entries (fs.ErrNotExist) are skipped; the
// first non-ErrNotExist error (such as EACCES on a guest-unreadable directory)
// is retained and returned so callers never silently treat unreadable trees as
// zero bytes, while still continuing to detect limit breaches in readable peers.
func dirSizeBounded(root string, limit int64, done <-chan struct{}, maxEntries int, maxDur time.Duration) (int64, bool, error) {
	w := diskWalker{
		limit:      limit,
		done:       done,
		maxEntries: maxEntries,
		stack:      []string{root},
	}
	if maxDur > 0 {
		w.deadline = time.Now().Add(maxDur)
	}
	for len(w.stack) > 0 {
		if outcome := w.checkStoppedOrExpired(); outcome != walkContinue {
			return w.finish(outcome)
		}
		dir := w.stack[len(w.stack)-1]
		w.stack = w.stack[:len(w.stack)-1]
		if outcome := w.walkDir(dir); outcome != walkContinue {
			return w.finish(outcome)
		}
	}
	return w.total, false, w.firstErr
}

func (w *diskWalker) finish(outcome diskWalkOutcome) (int64, bool, error) {
	switch outcome {
	case walkExceeded:
		return w.total, false, nil
	case walkCanceled:
		return w.total, false, context.Canceled
	case walkBudgetHit:
		return w.total, true, w.firstErr
	default:
		return w.total, false, w.firstErr
	}
}

func (w *diskWalker) recordErr(err error) {
	if err != nil && !errors.Is(err, fs.ErrNotExist) && w.firstErr == nil {
		w.firstErr = err
	}
}

func (w *diskWalker) checkStoppedOrExpired() diskWalkOutcome {
	select {
	case <-w.done:
		return walkCanceled
	default:
	}
	if !w.deadline.IsZero() && time.Now().After(w.deadline) {
		return walkBudgetHit
	}
	return walkContinue
}

func (w *diskWalker) walkDir(dir string) diskWalkOutcome {
	f, err := os.Open(dir)
	if err != nil {
		w.recordErr(err)
		return walkContinue
	}
	defer f.Close()

	for {
		if outcome := w.checkStoppedOrExpired(); outcome != walkContinue {
			return outcome
		}
		batch, rerr := f.ReadDir(diskWalkBatchSize)
		for _, d := range batch {
			if outcome := w.visitEntry(dir, d); outcome != walkContinue {
				return outcome
			}
		}
		if errors.Is(rerr, io.EOF) {
			return walkContinue
		}
		if rerr != nil {
			w.recordErr(rerr)
			return walkContinue
		}
	}
}

func (w *diskWalker) visitEntry(dir string, d fs.DirEntry) diskWalkOutcome {
	w.entries++
	if w.maxEntries > 0 && w.entries > w.maxEntries {
		return walkBudgetHit
	}
	if d.Type()&fs.ModeSymlink != 0 {
		return walkContinue
	}
	if d.IsDir() {
		w.stack = append(w.stack, filepath.Join(dir, d.Name()))
		return walkContinue
	}
	fi, ierr := d.Info()
	if ierr != nil {
		w.recordErr(ierr)
		return walkContinue
	}
	if fi.Mode().IsRegular() {
		w.total += fi.Size()
		if w.limit > 0 && w.total > w.limit {
			return walkExceeded
		}
	}
	return walkContinue
}
