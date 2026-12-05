package host

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func writeCgroupResourceFiles(t *testing.T, dir string, memBytes, cpuUsec int64) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "memory.current"), []byte(formatIntLine(memBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	cpu := "usage_usec " + formatIntLine(cpuUsec) + "user_usec " + formatIntLine(cpuUsec)
	if err := os.WriteFile(filepath.Join(dir, "cpu.stat"), []byte(cpu), 0o600); err != nil {
		t.Fatal(err)
	}
}

func formatIntLine(n int64) string {
	return string(append(appendInt(nil, n), '\n'))
}

func appendInt(b []byte, n int64) []byte {
	if n == 0 {
		return append(b, '0')
	}
	var tmp [24]byte
	i := len(tmp)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		tmp[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		tmp[i] = '-'
	}
	return append(b, tmp[i:]...)
}

func TestResourceSamplerCPUPercentAndEdges(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 11, 29, 7, 0, 0, 0, time.UTC)

	// Initial baseline: 1.0 s of cumulative CPU, 512 MiB memory.
	writeCgroupResourceFiles(t, dir, 512<<20, 1_000_000)
	var sampler ResourceSampler
	sampler.Prime(dir, t0)

	// +400,000 usec over 1 s -> 40.0%.
	writeCgroupResourceFiles(t, dir, 600<<20, 1_400_000)
	snap, ok := sampler.Sample(dir, 0, t0.Add(time.Second))
	if !ok || snap.CPUPercent == nil || *snap.CPUPercent != 40.0 || snap.MemoryCurrent != 600<<20 {
		t.Fatalf("40%% sample = %+v, ok=%v; want cpu=40.0 mem=%d", snap, ok, int64(600<<20))
	}

	// +1,500,000 usec over 1 s across 2 cores -> 150.0%.
	writeCgroupResourceFiles(t, dir, 700<<20, 2_900_000)
	snap, ok = sampler.Sample(dir, 700<<20, t0.Add(2*time.Second))
	if !ok || snap.CPUPercent == nil || *snap.CPUPercent != 150.0 {
		t.Fatalf("150%% sample = %+v, ok=%v; want cpu=150.0", snap, ok)
	}

	// Idle tick (+0 usec over 1 s) -> 0.0% (non-nil).
	snap, ok = sampler.Sample(dir, 700<<20, t0.Add(3*time.Second))
	if !ok || snap.CPUPercent == nil || *snap.CPUPercent != 0.0 {
		t.Fatalf("idle sample = %+v, ok=%v; want cpu=0.0", snap, ok)
	}

	// Counter reset (lower usage_usec than previous) omits CPU instead of returning negative.
	writeCgroupResourceFiles(t, dir, 700<<20, 100_000)
	snap, ok = sampler.Sample(dir, 700<<20, t0.Add(4*time.Second))
	if !ok || snap.CPUPercent != nil {
		t.Fatalf("counter-reset sample = %+v, ok=%v; want nil CPUPercent", snap, ok)
	}

	// Sub-microsecond elapsed time omits CPU instead of dividing by zero.
	writeCgroupResourceFiles(t, dir, 700<<20, 100_005)
	snap, ok = sampler.Sample(dir, 700<<20, t0.Add(4*time.Second+500*time.Nanosecond))
	if !ok || snap.CPUPercent != nil {
		t.Fatalf("sub-microsecond sample = %+v, ok=%v; want nil CPUPercent", snap, ok)
	}
}

func TestResourceStatsRecordReadStalenessAndInfoFrom(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))
	if err := os.MkdirAll(filepath.Join(home, "run"), 0o700); err != nil {
		t.Fatal(err)
	}

	cgDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	id := "abcd2345"

	writeCgroupResourceFiles(t, cgDir, 2147483648, 1_000_000)
	var sampler ResourceSampler
	sampler.Prime(cgDir, now.Add(-time.Second))

	writeCgroupResourceFiles(t, cgDir, 2254857830, 1_400_000)
	sampler.Record(id, cgDir, 2254857830, now)

	snap, ok := ReadResourceStats(id, now.Add(2*time.Second))
	if !ok || snap.CPUPercent == nil || *snap.CPUPercent != 40.0 || snap.MemoryCurrent != 2254857830 {
		t.Fatalf("ReadResourceStats fresh = %+v, ok=%v", snap, ok)
	}

	// Stale snapshots (> 15 s old) are ignored.
	if _, ok := ReadResourceStats(id, now.Add(resourceStatsMaxAge+time.Second)); ok {
		t.Fatal("ReadResourceStats returned ok for stale snapshot")
	}

	// Live running session gets MemoryCurrent and CPUPercent from infoFrom.
	m := &Manifest{
		ID:     id,
		Name:   "api",
		Agent:  AgentInfo{Kind: "claude"},
		Cwd:    "/srv/app",
		Limits: Limits{MemoryMax: 3113851290},
		Status: Status{State: StateWorking, Since: now},
	}
	live := infoFrom(m, true)
	if live.MemoryCurrent != 2254857830 || live.CPUPercent == nil || *live.CPUPercent != 40.0 {
		t.Fatalf("infoFrom(live) = mem:%d cpu:%v, want mem:2254857830 cpu:40.0", live.MemoryCurrent, live.CPUPercent)
	}

	// Child session sharing the sandbox unit inherits the primary snapshot.
	child := &Manifest{
		ID:        "child123",
		Name:      "shell",
		SandboxOf: id,
		Agent:     AgentInfo{Kind: "shell"},
		Status:    Status{State: StateIdle, Since: now},
	}
	childInfo := infoFrom(child, true)
	if childInfo.MemoryCurrent != 2254857830 || childInfo.CPUPercent == nil || *childInfo.CPUPercent != 40.0 {
		t.Fatalf("infoFrom(child) = mem:%d cpu:%v, want mem:2254857830 cpu:40.0", childInfo.MemoryCurrent, childInfo.CPUPercent)
	}

	// Ended or dead sessions omit CPUPercent.
	ended := *m
	ended.Status.State = StateExited
	if info := infoFrom(&ended, true); info.CPUPercent != nil {
		t.Fatalf("infoFrom(exited) unexpectedly set CPUPercent = %v", *info.CPUPercent)
	}
	if info := infoFrom(m, false); info.CPUPercent != nil {
		t.Fatalf("infoFrom(dead) unexpectedly set CPUPercent = %v", *info.CPUPercent)
	}

	// Throttle skips redundant identical writes within resourceRefreshInterval,
	// then writes again after the heartbeat interval.
	fi1, err := os.Stat(paths.ResourceStats(id))
	if err != nil {
		t.Fatal(err)
	}
	sampler.Record(id, cgDir, 2254857830, now.Add(time.Second)) // CPU dropped to 0%, so writes
	if s2, ok := ReadResourceStats(id, now.Add(2*time.Second)); !ok || s2.CPUPercent == nil || *s2.CPUPercent != 0 {
		t.Fatalf("after idle tick ReadResourceStats = %+v, ok=%v", s2, ok)
	}
	// Another identical idle tick 1 s later should NOT overwrite (mtime/at unchanged).
	sampler.Record(id, cgDir, 2254857830, now.Add(2*time.Second))
	s3, ok := ReadResourceStats(id, now.Add(3*time.Second))
	if !ok || !s3.At.Equal(now.Add(time.Second)) {
		t.Fatalf("expected throttled write to keep previous timestamp %v, got %v (stat=%v)", now.Add(time.Second), s3.At, fi1.Size())
	}
	// After 5 s heartbeat interval, idle tick DOES refresh timestamp.
	sampler.Record(id, cgDir, 2254857830, now.Add(time.Second+resourceRefreshInterval))
	s4, ok := ReadResourceStats(id, now.Add(2*time.Second+resourceRefreshInterval))
	if !ok || !s4.At.Equal(now.Add(time.Second+resourceRefreshInterval)) {
		t.Fatalf("expected heartbeat write to refresh timestamp, got %v", s4.At)
	}

	// RemoveResourceStats deletes the runtime file cleanly.
	RemoveResourceStats(id)
	if _, err := os.Stat(paths.ResourceStats(id)); !os.IsNotExist(err) {
		t.Fatalf("ResourceStats still exists after RemoveResourceStats: %v", err)
	}

	// Negative / non-finite values in corrupt files are dropped.
	neg := -5.0
	if err := writeResourceStats(id, ResourceSnapshot{At: now, CPUPercent: &neg}); err != nil {
		t.Fatal(err)
	}
	if bad, ok := ReadResourceStats(id, now); !ok || bad.CPUPercent != nil {
		t.Fatalf("expected negative CPUPercent to be sanitized to nil, got %+v ok=%v", bad, ok)
	}
	RemoveResourceStats(id)
}

func TestResolveSessionLimitsNoShrinkForSandboxesKeeps0024ForUnwalled(t *testing.T) {
	fakeProc := t.TempDir()
	// 4 GiB host -> DefaultMemoryMax() = 2.9 GiB (< 4 GiB and < 8 GiB).
	if err := os.WriteFile(filepath.Join(fakeProc, "meminfo"), []byte("MemTotal:        4194304 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	origProc := procRoot
	procRoot = fakeProc
	t.Cleanup(func() { procRoot = origProc })

	hostDefault := DefaultMemoryMax()
	if hostDefault <= 0 || hostDefault >= 4<<30 {
		t.Fatalf("DefaultMemoryMax = %d, want between 0 and 4GiB", hostDefault)
	}

	// Unwalled session keeps decision 0024: oversized cap is lowered to host limit.
	unwalled := resolveSessionLimits(8<<30, 0, 0, "claude", false)
	if unwalled.MemoryMax != hostDefault {
		t.Errorf("unwalled 8GiB MemoryMax = %d, want lowered to %d", unwalled.MemoryMax, hostDefault)
	}

	// Walled sandbox keeps decision 0042: explicit size is never lowered.
	walledExplicit := resolveSessionLimits(8<<30, 0, 0, "claude", true)
	if walledExplicit.MemoryMax != 8<<30 {
		t.Errorf("walled 8GiB MemoryMax = %d, want 8GiB (unshrunk)", walledExplicit.MemoryMax)
	}
	walledExplicit4G := resolveSessionLimits(4<<30, 0, 0, "shell", true)
	if walledExplicit4G.MemoryMax != 4<<30 {
		t.Errorf("walled explicit 4GiB MemoryMax = %d, want 4GiB (unshrunk)", walledExplicit4G.MemoryMax)
	}

	// Walled sandbox with omitted/auto size caps the agent default (4 GiB) at the
	// host's session ceiling for that wall so a default session fits an empty 4 GiB host.
	walledDefault := resolveSessionLimits(0, 0, 0, "claude", true)
	if walledDefault.MemoryMax != hostDefault || walledDefault.MemoryAsked != 0 {
		t.Errorf("walled default MemoryMax = %d (asked=%d), want hostDefault %d (asked=0)", walledDefault.MemoryMax, walledDefault.MemoryAsked, hostDefault)
	}
	microVMDefault := resolveSessionLimitsForWall(0, 0, 0, "shell", true, true, false)
	wantMicroVM := sandbox.MaxGuestMemoryForRoom(hostDefault, true)
	if microVMDefault.MemoryMax != wantMicroVM || sandbox.MicroVMUnitMemoryMax(microVMDefault.MemoryMax) > hostDefault {
		t.Errorf("microvm default MemoryMax = %d (unit=%d), want %d <= %d", microVMDefault.MemoryMax, sandbox.MicroVMUnitMemoryMax(microVMDefault.MemoryMax), wantMicroVM, hostDefault)
	}

	// On a host whose ceiling exceeds 4 GiB, the agent default stays 4 GiB.
	if err := os.WriteFile(filepath.Join(fakeProc, "meminfo"), []byte("MemTotal:       16777216 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bigDefault := resolveSessionLimitsForWall(0, 0, 0, "shell", true, true, false)
	if bigDefault.MemoryMax != 4<<30 {
		t.Errorf("16GiB host microvm default MemoryMax = %d, want 4GiB", bigDefault.MemoryMax)
	}
}
