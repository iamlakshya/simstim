package api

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
