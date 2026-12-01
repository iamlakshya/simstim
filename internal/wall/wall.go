// Package wall builds and probes the isolation wall around a session's sandbox
// (isolation spec 5.1).
package wall

import (
	"context"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// Level is how strong a wall is. A higher level is stronger.
type Level = api.WallLevel

const (
	// None is W0: no wall, as before isolation.
	None = api.WallNone
	// Process is W1: namespaces, Landlock and seccomp on the host kernel,
	// built with bubblewrap.
	Process = api.WallProcess
	// GVisor is W2: gVisor's user-space kernel in front of the host kernel.
	GVisor = api.WallGVisor
	// MicroVM is W3: a guest kernel on KVM or Nitro.
	MicroVM = api.WallMicroVM
)

// ParseLevel reads "none", "process", "gvisor" or "microvm".
func ParseLevel(s string) (Level, error) {
	return api.ParseLevel(s)
}

// RootMode says whether a sandbox's root file system resets across starts.
type RootMode int

const (
	// RootReset resets the root file system on each start, keeping /work and
	// agent state.
	RootReset RootMode = iota
	// RootKeep keeps root file system changes across starts.
	RootKeep
)

// ImageRef names a pinned guest image for microvm sandboxes.
type ImageRef struct {
	Ref        string
	Digest     string
	RootHash   string
	DataBlocks uint64
	Path       string
}

// Mount is one granted host folder in a sandbox.
type Mount struct {
	Host  string
	Guest string
	Write bool
}

// Spec describes the sandbox to prepare.
type Spec struct {
	ID         string
	SessionDir string
	Image      *ImageRef
	Mounts     []Mount
	StateDirs  []string
	CacheDirs  []string
	MemoryMax  int64
	CPUs       int
	DiskMax    int64
	Root       RootMode
	Helper     string
}

// Abilities are optional abilities of a sandbox.
type Abilities struct {
	Freeze  bool
	Reflink bool
}

// Exit describes how a sandbox ended.
type Exit struct {
	Code   int
	Signal string
	Err    error
}

// Sandbox is one session's sandbox.
type Sandbox interface {
	Start(ctx context.Context) (net.Conn, error)
	Stop(ctx context.Context, grace time.Duration) error
	Kill() error
	Wait() Exit
	Destroy() error
	Abilities() Abilities
}

// Freezer is an optional Sandbox capability that freezes and thaws every
// process inside the sandbox from outside the wall (isolation spec 6.5).
type Freezer interface {
	Freeze(ctx context.Context) error
	Thaw() error
}

// Driver builds walls of one level on this host.
type Driver interface {
	Name() string
	Level() Level
	Probe(ctx context.Context) Probe
	Prepare(ctx context.Context, spec Spec) (Sandbox, error)
	Open(ctx context.Context, sessionDir string) (Sandbox, error)
}

// Probe is what a driver found on this host (isolation spec 5.1).
type Probe struct {
	Driver  string            `json:"driver"`
	Level   Level             `json:"level"`
	OK      bool              `json:"ok"`
	Code    string            `json:"code,omitempty"`
	Reason  string            `json:"reason,omitempty"`
	Fix     string            `json:"fix,omitempty"`
	Version string            `json:"version,omitempty"`
	Facts   map[string]string `json:"facts,omitempty"`
}

// ToAPI turns p into its wire representation.
func (p Probe) ToAPI() api.WallProbe {
	var facts map[string]string
	if len(p.Facts) > 0 {
		facts = make(map[string]string, len(p.Facts))
		for k, v := range p.Facts {
			facts[k] = v
		}
	}
	return api.WallProbe{
		Driver:  p.Driver,
		Level:   p.Level.String(),
		OK:      p.OK,
		Reason:  p.Reason,
		Fix:     p.Fix,
		Version: p.Version,
		Facts:   facts,
	}
}

// Best is the strongest level whose driver probed OK, or None when none did.
func Best(probes []Probe) Level {
	best := None
	for _, p := range probes {
		if p.OK && p.Level > best {
			best = p.Level
		}
	}
	return best
}

// SortDrivers returns a copy of ds sorted strongest level first, breaking
// microvm ties with Nitro ahead of Cloud Hypervisor and Firecracker, and
// deduplicating by driver name.
func SortDrivers(ds []Driver) []Driver {
	seen := make(map[string]bool, len(ds))
	out := make([]Driver, 0, len(ds))
	for _, d := range ds {
		if d == nil || d.Name() == "" || seen[d.Name()] {
			continue
		}
		seen[d.Name()] = true
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Level() != out[j].Level() {
			return out[i].Level() > out[j].Level()
		}
		ri, rj := driverOrderRank(out[i].Name()), driverOrderRank(out[j].Name())
		if ri != rj {
			return ri < rj
		}
		return out[i].Name() < out[j].Name()
	})
	return out
}

// driverOrderRank breaks ties between drivers at the same Level so first-level
// Nitro Sandboxes beat Cloud Hypervisor and KVM Firecracker at microvm.
func driverOrderRank(name string) int {
	switch name {
	case "nitro":
		return 0
	case "chv":
		return 1
	case "firecracker":
		return 2
	default:
		return 10
	}
}

// WorkspaceGuestPath returns the guest path under /work/ for a host workspace.
func WorkspaceGuestPath(hostWorkspace string) string {
	base := filepath.Base(filepath.Clean(hostWorkspace))
	var sb strings.Builder
	for _, r := range base {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			sb.WriteRune(r)
		default:
			sb.WriteRune('_')
		}
	}
	clean := strings.TrimLeft(sb.String(), ".")
	if clean == "" {
		clean = "workspace"
	}
	return "/work/" + clean
}
