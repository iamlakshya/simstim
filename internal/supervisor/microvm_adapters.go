package supervisor

import (
	"context"
	"net"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

// chvSandbox adapts *chv.Sandbox (which returns wall.Exit) to the supervisor's
// Sandbox interface and exposes Cloud Hypervisor's captured stderr tail and
// memory snapshot lifecycle (DX 17).
type chvSandbox struct {
	inner         *chv.Sandbox
	vmmVersion    string
	toolsRootHash string
	imageRootHash string
}

func (c *chvSandbox) Start(ctx context.Context) (net.Conn, error) { return c.inner.Start(ctx) }
func (c *chvSandbox) Stop(ctx context.Context, grace time.Duration) error {
	return c.inner.Stop(ctx, grace)
}
func (c *chvSandbox) Kill() error                  { return c.inner.Kill() }
func (c *chvSandbox) Destroy() error               { return c.inner.Destroy() }
func (c *chvSandbox) Stderr() string               { return c.inner.Stderr() }
func (c *chvSandbox) BootTimings() chv.BootTimings { return c.inner.BootTimings() }
func (c *chvSandbox) PauseAndSnapshot(ctx context.Context, destDir string) error {
	return c.inner.PauseAndSnapshot(ctx, destDir)
}
func (c *chvSandbox) ResumeVM(ctx context.Context) error    { return c.inner.ResumeVM(ctx) }
func (c *chvSandbox) ShutdownVMM(ctx context.Context) error { return c.inner.ShutdownVMM(ctx) }
func (c *chvSandbox) RedialVsock(ctx context.Context) (net.Conn, error) {
	return c.inner.RedialVsock(ctx)
}
func (c *chvSandbox) SnapshotMeta(m *host.Manifest) host.MemorySnapshotMeta {
	return buildDriverSnapshotMeta(chv.DriverName, c.vmmVersion, c.toolsRootHash, c.imageRootHash, m)
}
func (c *chvSandbox) Wait() Exit {
	ex := c.inner.Wait()
	return Exit{Code: ex.Code, Signal: ex.Signal, Err: ex.Err}
}

// firecrackerSandbox adapts *firecracker.Sandbox to the supervisor's Sandbox
// interface and exposes Firecracker's captured stderr tail and memory snapshot
// lifecycle (DX 17).
type firecrackerSandbox struct {
	inner         *firecracker.Sandbox
	vmmVersion    string
	toolsRootHash string
	imageRootHash string
}

func (f *firecrackerSandbox) Start(ctx context.Context) (net.Conn, error) { return f.inner.Start(ctx) }
func (f *firecrackerSandbox) Stop(ctx context.Context, grace time.Duration) error {
	return f.inner.Stop(ctx, grace)
}
func (f *firecrackerSandbox) Kill() error    { return f.inner.Kill() }
func (f *firecrackerSandbox) Destroy() error { return f.inner.Destroy() }
func (f *firecrackerSandbox) Stderr() string { return f.inner.Stderr() }
func (f *firecrackerSandbox) PauseAndSnapshot(ctx context.Context, destDir string) error {
	return f.inner.PauseAndSnapshot(ctx, destDir)
}
func (f *firecrackerSandbox) ResumeVM(ctx context.Context) error    { return f.inner.ResumeVM(ctx) }
func (f *firecrackerSandbox) ShutdownVMM(ctx context.Context) error { return f.inner.ShutdownVMM(ctx) }
func (f *firecrackerSandbox) RedialVsock(ctx context.Context) (net.Conn, error) {
	return f.inner.RedialVsock(ctx)
}
func (f *firecrackerSandbox) SnapshotMeta(m *host.Manifest) host.MemorySnapshotMeta {
	return buildDriverSnapshotMeta(firecracker.DriverName, f.vmmVersion, f.toolsRootHash, f.imageRootHash, m)
}
func (f *firecrackerSandbox) Wait() Exit {
	ex := f.inner.Wait()
	return Exit{Code: ex.Code, Signal: ex.Signal, Err: ex.Err}
}

// nitroSandbox adapts *nitro.Sandbox to the supervisor's Sandbox interface.
type nitroSandbox struct {
	inner *nitro.Sandbox
}

func (n *nitroSandbox) Start(ctx context.Context) (net.Conn, error) { return n.inner.Start(ctx) }
func (n *nitroSandbox) Stop(ctx context.Context, grace time.Duration) error {
	return n.inner.Stop(ctx, grace)
}
func (n *nitroSandbox) Kill() error    { return n.inner.Kill() }
func (n *nitroSandbox) Destroy() error { return n.inner.Destroy() }
func (n *nitroSandbox) Wait() Exit {
	ex := n.inner.Wait()
	return Exit{Code: ex.Code, Signal: ex.Signal, Err: ex.Err}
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
