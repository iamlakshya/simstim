package supervisor

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

// defaultDiskFreePercent is the minimum free filesystem percentage required
// under the session folder before the supervisor stops the sandbox (spec 17.1,
// question 101).
const defaultDiskFreePercent = 5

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
	if diskMax > 0 {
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
				detail := fmt.Sprintf("session disk allocated %d bytes, above disk_max %d bytes", alloc, diskMax)
				s.triggerDiskFull(detail)
				return
			}
		} else if used := dirSize(sessDir); used > diskMax {
			detail := fmt.Sprintf("session used %d bytes, above disk_max %d bytes", used, diskMax)
			s.triggerDiskFull(detail)
			return
		}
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

func (s *Supervisor) triggerDiskFull(detail string) {
	s.log.Warn("stopping sandbox: disk_full", "detail", detail)
	s.audit.Record(AuditEntry{Event: "disk_full", Session: s.id, Detail: detail})
	s.mu.Lock()
	s.alertEvent(alerts.DiskFull)
	s.mu.Unlock()
	s.requestStopKind(stopKindDiskFull, "disk_full: "+detail, true)
}

func dirSize(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // best-effort walk skips entries that vanish while measuring
		}
		if d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if fi, err := d.Info(); err == nil && fi.Mode().IsRegular() {
			total += fi.Size()
		}
		return nil
	})
	return total
}
