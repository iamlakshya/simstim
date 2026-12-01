package api

import (
	"encoding/json"
	"fmt"
	"strings"
)

// WallLevel is how strong a wall is. A higher level is stronger.
type WallLevel int

const (
	// WallNone is W0: no wall, as before isolation.
	WallNone WallLevel = 0
	// WallProcess is W1: namespaces, Landlock and seccomp on the host kernel,
	// built with bubblewrap.
	WallProcess WallLevel = 1
	// WallGVisor is W2: gVisor's user-space kernel in front of the host kernel.
	WallGVisor WallLevel = 2
	// WallMicroVM is W3: a guest kernel on KVM or Nitro.
	WallMicroVM WallLevel = 3
)

// ParseLevel reads "none", "process", "gvisor" or "microvm".
func ParseLevel(s string) (WallLevel, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case LevelNone:
		return WallNone, nil
	case LevelProcess:
		return WallProcess, nil
	case LevelGVisor:
		return WallGVisor, nil
	case LevelMicroVM:
		return WallMicroVM, nil
	default:
		return WallNone, fmt.Errorf("unknown wall level %q (use none, process, gvisor or microvm)", s)
	}
}

// String returns the level's name, as users type it.
func (l WallLevel) String() string {
	switch l {
	case WallNone:
		return LevelNone
	case WallProcess:
		return LevelProcess
	case WallGVisor:
		return LevelGVisor
	case WallMicroVM:
		return LevelMicroVM
	default:
		return LevelNone
	}
}

// MarshalJSON encodes l as its level name string.
func (l WallLevel) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(l.String())
	if err != nil {
		return nil, fmt.Errorf("encode wall level: %w", err)
	}
	return b, nil
}

// UnmarshalJSON decodes l from its level name string.
func (l *WallLevel) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("decode wall level: %w", err)
	}
	v, err := ParseLevel(s)
	if err != nil {
		return err
	}
	*l = v
	return nil
}

// WallLevelRank returns the strength rank of a canonical wall level
// (none=0, process=1, gvisor=2, microvm=3), or -1 if unknown.
func WallLevelRank(s string) int {
	lvl, err := ParseLevel(s)
	if err != nil {
		return -1
	}
	return int(lvl)
}

// CanonicalWallLevel translates known wall driver aliases (such as "vz") to
// their canonical wall level name ("none", "process", "gvisor" or "microvm"),
// returning "" if s is not a known wall level or alias.
func CanonicalWallLevel(s string) string {
	norm := strings.ToLower(strings.TrimSpace(s))
	if norm == "vz" {
		norm = LevelMicroVM
	}
	lvl, err := ParseLevel(norm)
	if err != nil {
		return ""
	}
	return lvl.String()
}

// ParseWallLevel validates "none", "process", "gvisor" or "microvm" and
// returns its canonical name and strength rank (0..3).
func ParseWallLevel(s string) (canonical string, rank int, err error) {
	lvl, err := ParseLevel(s)
	if err != nil {
		return LevelNone, 0, err
	}
	return lvl.String(), int(lvl), nil
}

// WallProbe is one wall driver's probe result, as the client sees it
// (isolation spec 5.1 and 10.6).
type WallProbe struct {
	Driver  string            `json:"driver"`
	Level   string            `json:"level"`
	OK      bool              `json:"ok"`
	Reason  string            `json:"reason,omitempty"`
	Fix     string            `json:"fix,omitempty"`
	Version string            `json:"version,omitempty"`
	Facts   map[string]string `json:"facts,omitempty"`
}

// WallInfo is a session's wall, in its row.
type WallInfo struct {
	Level             string `json:"level"`
	NextLevel         string `json:"next_level,omitempty"`
	Driver            string `json:"driver"`
	Version           string `json:"version,omitempty"`
	Runtime           string `json:"runtime,omitempty"`
	KernelVersion     string `json:"kernel_version,omitempty"`
	Floor             string `json:"floor,omitempty"`
	DowngradedFrom    string `json:"downgraded_from,omitempty"`
	Preset            string `json:"preset,omitempty"`
	PackageManagers   string `json:"package_managers,omitempty"`
	MinReleaseAge     string `json:"min_release_age,omitempty"`
	Image             string `json:"image,omitempty"`
	ImageDigest       string `json:"image_digest,omitempty"`
	System            string `json:"system,omitempty"`
	Docker            bool   `json:"docker,omitempty"`
	Sudo              bool   `json:"sudo,omitempty"`
	GuestHome         string `json:"guest_home,omitempty"`
	WorkspaceGuest    string `json:"workspace_guest,omitempty"`
	Checkpoints       int    `json:"checkpoints,omitempty"`
	CheckpointsPaused string `json:"checkpoints_paused,omitempty"`
	CheckpointsOff    string `json:"checkpoints_off,omitempty"`
	MemoryKept        bool   `json:"memory_kept,omitempty"`
	OwnAccount        bool   `json:"own_account,omitempty"`
	Slot              string `json:"slot,omitempty"`
}

// IsWalled reports whether w describes a session running inside a sandbox wall
// (under a supervisor and guest init), rather than an unwalled session
// (driver "none" or no wall record).
func IsWalled(w *WallInfo) bool {
	if w == nil || w.Driver == LevelNone {
		return false
	}
	return w.Driver != "" || (w.Level != "" && w.Level != LevelNone)
}

// UsesSupervisor reports whether w describes a session running on the
// supervisor's path, including unwalled sessions driven by the "none" driver
// (isolation spec 21.6).
func UsesSupervisor(w *WallInfo) bool {
	return w != nil && (w.Driver != "" || (w.Level != "" && w.Level != LevelNone))
}
