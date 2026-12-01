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
	vmmVersion    string
	toolsRootHash string
	imageRootHash string
}

func (c *chvSandbox) SnapshotMeta(m *host.Manifest) host.MemorySnapshotMeta {
	return buildDriverSnapshotMeta(chv.DriverName, c.vmmVersion, c.toolsRootHash, c.imageRootHash, m)
}

// firecrackerSandbox embeds *firecracker.Sandbox and attaches runtime metadata
// for memory snapshot validation (DX 17).
type firecrackerSandbox struct {
	*firecracker.Sandbox
	vmmVersion    string
	toolsRootHash string
	imageRootHash string
}

func (f *firecrackerSandbox) SnapshotMeta(m *host.Manifest) host.MemorySnapshotMeta {
	return buildDriverSnapshotMeta(firecracker.DriverName, f.vmmVersion, f.toolsRootHash, f.imageRootHash, m)
}

func buildDriverSnapshotMeta(driver, vmmVer, toolsHash, imageHash string, m *host.Manifest) host.MemorySnapshotMeta {
	meta := host.MemorySnapshotMeta{
		Version:       host.MemorySnapshotSchemaVersion,
		Driver:        driver,
		VMMVersion:    vmmVer,
		ToolsRootHash: toolsHash,
		ImageRootHash: imageHash,
		AgentsDigest:  m.Agents,
		CPUs:          m.Limits.CPUs,
		MemoryBytes:   m.Limits.MemoryMax,
		VsockSocket:   paths.VsockSocket(m.ID),
		PausedAt:      time.Now().UTC(),
	}
	if m.Wall != nil {
		meta.Runtime = m.Wall.Runtime
		if meta.VMMVersion == "" {
			meta.VMMVersion = m.Wall.Version
		}
	}
	if meta.ImageRootHash == "" && m.Image != nil {
		meta.ImageRootHash = m.Image.RootHash
	}
	return meta
}
