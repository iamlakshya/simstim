package host_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
)

func TestMemorySnapshotInstallValidateAndRemove(t *testing.T) {
	hosttest.New(t)
	id := host.NewID()
	sessDir := paths.SessionDir(id)
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}

	stageDir := filepath.Join(sessDir, ".memory-tmp-test")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config.json", "state.json", "memory-ranges"} {
		if err := os.WriteFile(filepath.Join(stageDir, name), []byte("payload-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	meta := host.MemorySnapshotMeta{
		Driver:        chv.DriverName,
		VMMVersion:    "55.0",
		Runtime:       "chv-v55.0-k6.18.62",
		ToolsRootHash: strings.Repeat("a", 64),
		ImageRootHash: strings.Repeat("b", 64),
		AgentsDigest:  strings.Repeat("c", 64),
		CPUs:          2,
		MemoryBytes:   1 << 30,
		VsockSocket:   paths.VsockSocket(id),
	}
	if err := host.InstallMemorySnapshot(id, stageDir, meta); err != nil {
		t.Fatalf("InstallMemorySnapshot: %v", err)
	}
	if !host.HasMemorySnapshot(id) {
		t.Fatal("HasMemorySnapshot = false after install")
	}
	fi, err := os.Stat(paths.MemorySnapshotMeta(id))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("memory.json mode = %v (%v), want 0600", fi, err)
	}

	expect := host.MemorySnapshotExpect{
		Driver:        chv.DriverName,
		Runtime:       "chv-v55.0-k6.18.62",
		ToolsRootHash: strings.Repeat("a", 64),
		ImageRootHash: strings.Repeat("b", 64),
		AgentsDigest:  strings.Repeat("c", 64),
		CPUs:          2,
		MemoryBytes:   1 << 30,
		VsockSocket:   paths.VsockSocket(id),
	}
	gotMeta, reason, ok := host.ValidateMemorySnapshot(id, expect)
	if !ok || reason != "" || gotMeta.BytesOnDisk <= 0 {
		t.Fatalf("ValidateMemorySnapshot = (%+v, %q, %v), want ok", gotMeta, reason, ok)
	}

	// Each field mismatch must fail validation with a clear reason.
	mismatches := []struct {
		name string
		mod  func(*host.MemorySnapshotExpect)
	}{
		{"driver", func(e *host.MemorySnapshotExpect) { e.Driver = firecracker.DriverName }},
		{"runtime", func(e *host.MemorySnapshotExpect) { e.Runtime = "chv-v56.0" }},
		{"tools", func(e *host.MemorySnapshotExpect) { e.ToolsRootHash = strings.Repeat("d", 64) }},
		{"image", func(e *host.MemorySnapshotExpect) { e.ImageRootHash = strings.Repeat("e", 64) }},
		{"agents", func(e *host.MemorySnapshotExpect) { e.AgentsDigest = strings.Repeat("f", 64) }},
		{"cpus", func(e *host.MemorySnapshotExpect) { e.CPUs = 4 }},
		{"memory", func(e *host.MemorySnapshotExpect) { e.MemoryBytes = 2 << 30 }},
		{"vsock", func(e *host.MemorySnapshotExpect) { e.VsockSocket = "/other/v.sock" }},
	}
	for _, tc := range mismatches {
		e := expect
		tc.mod(&e)
		if _, why, ok := host.ValidateMemorySnapshot(id, e); ok || why == "" {
			t.Errorf("%s mismatch unexpectedly validated: why=%q ok=%v", tc.name, why, ok)
		}
	}

	// Missing snapshot file must fail validation.
	if err := os.Remove(filepath.Join(paths.MemorySnapshotDir(id), "memory-ranges")); err != nil {
		t.Fatal(err)
	}
	if _, why, ok := host.ValidateMemorySnapshot(id, expect); ok || !strings.Contains(why, "memory-ranges") {
		t.Fatalf("missing memory-ranges = (%q, %v), want missing error", why, ok)
	}

	// RemoveMemorySnapshot cleans snapshot dir, metadata and stale tmp dirs.
	leftover := filepath.Join(sessDir, ".memory-tmp-stale")
	_ = os.MkdirAll(leftover, 0o700)
	if err := host.RemoveMemorySnapshot(id); err != nil {
		t.Fatalf("RemoveMemorySnapshot: %v", err)
	}
	if host.HasMemorySnapshot(id) {
		t.Fatal("HasMemorySnapshot still true after RemoveMemorySnapshot")
	}
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Errorf("leftover temp dir still exists: %v", err)
	}
}

func TestStopKeepMemoryRefusalsIdempotencyAndDiscard(t *testing.T) {
	hosttest.New(t)
	now := time.Now().UTC()

	// 1. Non-microvm session refuses --keep-memory with keep_memory_wall.
	procID := host.NewID()
	pm := &host.Manifest{
		Schema: 1, ID: procID, Name: "proc-sess", CreatedAt: now, HostVersion: version.Version,
		Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    t.TempDir(),
		Status: host.Status{State: host.StateStopped, Since: now},
		Wall:   &host.WallRecord{Level: api.LevelProcess, Driver: "bwrap"},
	}
	if err := pm.Save(); err != nil {
		t.Fatal(err)
	}
	_, err := host.Stop(api.StopArgs{ID: procID, KeepMemory: true})
	var he *proto.Error
	if !errors.As(err, &he) || he.Code != "keep_memory_wall" || he.Hint == "" {
		t.Fatalf("Stop(process, KeepMemory) = %v, want keep_memory_wall with hint", err)
	}

	// 2. Cold-stopped microvm refuses --keep-memory with not_running.
	mvID := host.NewID()
	mm := &host.Manifest{
		Schema: 1, ID: mvID, Name: "mv-sess", CreatedAt: now, HostVersion: version.Version,
		Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    t.TempDir(),
		Limits: host.Limits{CPUs: 2, MemoryMax: 1 << 30},
		Status: host.Status{State: host.StateStopped, Since: now},
		Wall:   &host.WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	if err := mm.Save(); err != nil {
		t.Fatal(err)
	}
	_, err = host.Stop(api.StopArgs{ID: mvID, KeepMemory: true})
	if !errors.As(err, &he) || he.Code != "not_running" {
		t.Fatalf("Stop(cold stopped microvm, KeepMemory) = %v, want not_running", err)
	}

	// 3. Memory-kept microvm: --keep-memory is idempotent; plain stop discards snapshot.
	stage := filepath.Join(paths.SessionDir(mvID), ".memory-tmp-1")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"config.json", "state.json", "memory-ranges"} {
		_ = os.WriteFile(filepath.Join(stage, f), []byte("data"), 0o600)
	}
	if err := host.InstallMemorySnapshot(mvID, stage, host.MemorySnapshotMeta{
		Driver: chv.DriverName, CPUs: 2, MemoryBytes: 1 << 30,
	}); err != nil {
		t.Fatal(err)
	}
	mm.Wall.MemoryKept = true
	if err := mm.Save(); err != nil {
		t.Fatal(err)
	}

	resKeep, err := host.Stop(api.StopArgs{ID: mvID, KeepMemory: true})
	if err != nil || !resKeep.AlreadyStopped || !resKeep.MemoryKept {
		t.Fatalf("idempotent Stop(KeepMemory) = (%+v, %v)", resKeep, err)
	}
	// Attempting resume with changed CPUs while memory is kept is refused.
	if _, err := host.Resume(api.ResumeArgs{ID: mvID, CPUs: 4}); !errors.As(err, &he) || he.Code != "memory_snapshot_size" {
		t.Fatalf("Resume with changed CPUs while memory kept = %v, want memory_snapshot_size", err)
	}

	// Resuming a child session inside the stopped memory-kept sandbox also forwards CPUs
	// and returns memory_snapshot_size instead of silently ignoring --cpus.
	childID := host.NewID()
	cm := &host.Manifest{
		Schema: 1, ID: childID, Name: "mv-child", CreatedAt: now, HostVersion: version.Version,
		SandboxOf: mvID,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:       mm.Cwd,
		Status:    host.Status{State: host.StateStopped, Since: now},
		Wall:      &host.WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName, MemoryKept: true},
	}
	if err := cm.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := host.Resume(api.ResumeArgs{ID: childID, CPUs: 4}); !errors.As(err, &he) || he.Code != "memory_snapshot_size" {
		t.Fatalf("Resume(child, CPUs=4) while primary memory kept = %v, want memory_snapshot_size", err)
	}

	// Plain stop discards saved memory snapshot and clears Wall.MemoryKept.
	resPlain, err := host.Stop(api.StopArgs{ID: mvID})
	if err != nil || resPlain.AlreadyStopped || !resPlain.MemoryDiscarded || resPlain.MemoryKept {
		t.Fatalf("plain Stop discarding saved memory = (%+v, %v)", resPlain, err)
	}
	if host.HasMemorySnapshot(mvID) {
		t.Fatal("memory snapshot still present after plain stop")
	}
	reloaded, err := host.LoadManifest(mvID)
	if err != nil || reloaded.Wall == nil || reloaded.Wall.MemoryKept {
		t.Fatalf("manifest after plain stop = %+v (%v), want MemoryKept=false", reloaded, err)
	}

	// MemoryFallbackReason returns the label when set and empty otherwise.
	if got := host.MemoryFallbackReason(reloaded); got != "" {
		t.Fatalf("MemoryFallbackReason(clean) = %q, want empty", got)
	}
	reloaded.Labels = map[string]string{host.MemoryFallbackLabel: "snapshot state corrupt"}
	if got := host.MemoryFallbackReason(reloaded); got != "snapshot state corrupt" {
		t.Fatalf("MemoryFallbackReason(set) = %q, want %q", got, "snapshot state corrupt")
	}
}
