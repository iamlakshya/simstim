package supervisor

import (
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
)

// chvSandbox embeds *chv.Sandbox and attaches runtime metadata for memory
// snapshot validation (DX 17).
type chvSandbox struct {
	*chv.Sandbox
	runtimeLabel  string
	cpus          int
	memoryBytes   int64
	vmmVersion    string
	toolsRootHash string
	imageRootHash string
}

func (c *chvSandbox) SnapshotMeta(m *host.Manifest) host.MemorySnapshotMeta {
	return buildDriverSnapshotMeta(chv.DriverName, c.runtimeLabel, c.vmmVersion, c.toolsRootHash, c.imageRootHash, c.cpus, c.memoryBytes, m)
}

// firecrackerSandbox embeds *firecracker.Sandbox and attaches runtime metadata
// for memory snapshot validation (DX 17).
type firecrackerSandbox struct {
	*firecracker.Sandbox
	runtimeLabel  string
	cpus          int
	memoryBytes   int64
	vmmVersion    string
	toolsRootHash string
	imageRootHash string
}

func (f *firecrackerSandbox) SnapshotMeta(m *host.Manifest) host.MemorySnapshotMeta {
	return buildDriverSnapshotMeta(firecracker.DriverName, f.runtimeLabel, f.vmmVersion, f.toolsRootHash, f.imageRootHash, f.cpus, f.memoryBytes, m)
}

func buildDriverSnapshotMeta(driver, runtimeLabel, vmmVer, toolsHash, imageHash string, cpus int, mem int64, m *host.Manifest) host.MemorySnapshotMeta {
	defCPUs, defMem, _ := resolveMicroVMLimits(m.Limits)
	if cpus <= 0 {
		cpus = defCPUs
	}
	if mem <= 0 {
		mem = defMem
	}
	meta := host.MemorySnapshotMeta{
		Version:       host.MemorySnapshotSchemaVersion,
		Driver:        driver,
		Runtime:       runtimeLabel,
		VMMVersion:    vmmVer,
		ToolsRootHash: toolsHash,
		ImageRootHash: imageHash,
		AgentsDigest:  m.Agents,
		CPUs:          cpus,
		MemoryBytes:   mem,
		VsockSocket:   paths.VsockSocket(m.ID),
		PausedAt:      time.Now().UTC(),
	}
	if m.Wall != nil {
		if meta.Runtime == "" {
			meta.Runtime = m.Wall.Runtime
		}
		if meta.VMMVersion == "" {
			meta.VMMVersion = m.Wall.Version
		}
	}
	if meta.ImageRootHash == "" && m.Image != nil {
		meta.ImageRootHash = m.Image.RootHash
	}
	return meta
}
