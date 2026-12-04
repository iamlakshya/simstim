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

	diskWalkBatchSize       = 256
	diskWalkMaxEntries      = 200_000
	diskWalkMaxTotalEntries = 2_000_000
	diskWalkMaxDuration     = 2 * time.Second
)

// Test hooks for disk walk budgets. Zero uses production defaults.
var (
	diskWalkMaxEntriesForTest      int
	diskWalkMaxTotalEntriesForTest int
	diskWalkMaxDurationForTest     time.Duration
)

func effectiveDiskWalkMaxEntries() int {
	if diskWalkMaxEntriesForTest > 0 {
		return diskWalkMaxEntriesForTest
	}
	return diskWalkMaxEntries
}

func effectiveDiskWalkMaxTotalEntries() int {
	if diskWalkMaxTotalEntriesForTest > 0 {
		return diskWalkMaxTotalEntriesForTest
	}
	return diskWalkMaxTotalEntries
}

func effectiveDiskWalkMaxDuration() time.Duration {
	if diskWalkMaxDurationForTest > 0 {
		return diskWalkMaxDurationForTest
	}
	return diskWalkMaxDuration
}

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

func (s *Supervisor) closeDiskWalk() {
	if s.diskWalk != nil {
		s.diskWalk.close()
		s.diskWalk = nil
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
	if s.diskWalk == nil || s.diskWalk.root != sessDir {
		s.closeDiskWalk()
		s.diskWalk = newDiskWalker(sessDir, diskMax, s.doneCh)
	}
	used, outcome, err := s.diskWalk.step(diskMax, effectiveDiskWalkMaxEntries(), effectiveDiskWalkMaxTotalEntries(), effectiveDiskWalkMaxDuration())
	switch outcome {
	case walkExceeded:
		s.closeDiskWalk()
		s.triggerDiskFull(fmt.Sprintf("session used %d bytes, above disk_max %d bytes", used, diskMax))
		return true
	case walkTotalCapHit:
		counted := s.diskWalk.totalEntries
		s.closeDiskWalk()
		s.triggerDiskFull(fmt.Sprintf("session directory exceeded measurement limit (%d entries); cannot verify disk_max %d bytes", counted, diskMax))
		return true
	case walkBudgetHit:
		// Keep s.diskWalk open so the next check resumes where this slice stopped.
		s.reportDiskWalkOutcome(sessDir, used, true, nil)
		return false
	case walkCanceled:
		s.closeDiskWalk()
		return false
	default:
		s.closeDiskWalk()
		s.reportDiskWalkOutcome(sessDir, used, false, err)
		return false
	}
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
		s.log.Warn("session disk usage check hit traversal budget; continuing on next check", "dir", sessDir, "counted_bytes", used)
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
	walkTotalCapHit
	walkCanceled
)

type diskWalker struct {
	root            string
	limit           int64
	done            <-chan struct{}
	maxEntries      int
	maxTotalEntries int
	deadline        time.Time
	total           int64
	entries         int
	totalEntries    int
	stack           []string
	curDir          string
	curFile         *os.File
	curBatch        []fs.DirEntry
	firstErr        error
}

func newDiskWalker(root string, limit int64, done <-chan struct{}) *diskWalker {
	return &diskWalker{
		root:  root,
		limit: limit,
		done:  done,
		stack: []string{root},
	}
}

func (w *diskWalker) close() {
	if w.curFile != nil {
		_ = w.curFile.Close()
		w.curFile = nil
	}
	w.curDir = ""
	w.curBatch = nil
	w.stack = nil
}

// dirSizeBounded sums regular file sizes under root using bounded ReadDir
// batches, stopping immediately when total exceeds limit, done closes, or the
// entry/time budget expires. Vanished entries (fs.ErrNotExist) are skipped; the
// first non-ErrNotExist error (such as EACCES on a guest-unreadable directory)
// is retained and returned so callers never silently treat unreadable trees as
// zero bytes, while still continuing to detect limit breaches in readable peers.
func dirSizeBounded(root string, limit int64, done <-chan struct{}, maxEntries int, maxDur time.Duration) (int64, bool, error) {
	w := newDiskWalker(root, limit, done)
	defer w.close()
	total, outcome, err := w.step(limit, maxEntries, 0, maxDur)
	return total, outcome == walkBudgetHit, err
}

func (w *diskWalker) step(limit int64, maxEntries, maxTotalEntries int, maxDur time.Duration) (int64, diskWalkOutcome, error) {
	w.limit = limit
	w.maxEntries = maxEntries
	w.maxTotalEntries = maxTotalEntries
	w.entries = 0
	if maxDur > 0 {
		w.deadline = time.Now().Add(maxDur)
	} else {
		w.deadline = time.Time{}
	}
	if w.limit > 0 && w.total > w.limit {
		return w.finish(walkExceeded)
	}
	if w.curFile != nil || len(w.curBatch) > 0 {
		if outcome := w.continueCurDir(); outcome != walkContinue {
			return w.finish(outcome)
		}
	}
	for len(w.stack) > 0 {
		if outcome := w.checkStoppedOrExpired(); outcome != walkContinue {
			return w.finish(outcome)
		}
		dir := w.stack[len(w.stack)-1]
		w.stack = w.stack[:len(w.stack)-1]
		if outcome := w.openAndWalkDir(dir); outcome != walkContinue {
			return w.finish(outcome)
		}
	}
	return w.total, walkContinue, w.firstErr
}

func (w *diskWalker) finish(outcome diskWalkOutcome) (int64, diskWalkOutcome, error) {
	switch outcome {
	case walkExceeded:
		return w.total, walkExceeded, nil
	case walkCanceled:
		return w.total, walkCanceled, context.Canceled
	case walkBudgetHit:
		return w.total, walkBudgetHit, w.firstErr
	case walkTotalCapHit:
		return w.total, walkTotalCapHit, w.firstErr
	default:
		return w.total, walkContinue, w.firstErr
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

func (w *diskWalker) openAndWalkDir(dir string) diskWalkOutcome {
	f, err := os.Open(dir)
	if err != nil {
		w.recordErr(err)
		return walkContinue
	}
	w.curDir = dir
	w.curFile = f
	w.curBatch = nil
	return w.continueCurDir()
}

func (w *diskWalker) continueCurDir() diskWalkOutcome {
	for {
		if outcome := w.drainBatch(); outcome != walkContinue {
			return outcome
		}
		if w.curFile == nil {
			w.curDir = ""
			return walkContinue
		}
		if outcome := w.checkStoppedOrExpired(); outcome != walkContinue {
			return outcome
		}
		batch, rerr := w.curFile.ReadDir(diskWalkBatchSize)
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				w.recordErr(rerr)
			}
			_ = w.curFile.Close()
			w.curFile = nil
			if len(batch) == 0 {
				w.curDir = ""
				return walkContinue
			}
		}
		w.curBatch = batch
	}
}

func (w *diskWalker) drainBatch() diskWalkOutcome {
	for len(w.curBatch) > 0 {
		if outcome := w.checkStoppedOrExpired(); outcome != walkContinue {
			return outcome
		}
		if w.maxTotalEntries > 0 && w.totalEntries >= w.maxTotalEntries {
			return walkTotalCapHit
		}
		if w.maxEntries > 0 && w.entries >= w.maxEntries {
			return walkBudgetHit
		}
		d := w.curBatch[0]
		w.curBatch = w.curBatch[1:]
		if outcome := w.visitEntry(w.curDir, d); outcome != walkContinue {
			return outcome
		}
	}
	w.curBatch = nil
	return walkContinue
}

func (w *diskWalker) visitEntry(dir string, d fs.DirEntry) diskWalkOutcome {
	w.entries++
	w.totalEntries++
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
