package main

import (
	"fmt"
	"path/filepath"
	"runtime"
	"time"

	"github.com/iamlakshya/simstim/internal/release"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/version"
)

// Config parameterises the launcher's runtime identity, state root and host OS
// operations so unit tests can exercise every path without root privileges.
type Config struct {
	CurrentVersion string
	Arch           string
	TargetPath     string
	SelfPath       string
	Signers        string
	Namespace      string

	BaseDir      string
	SlotCount    int
	SlotPrefix   string
	CallerUID    int
	CallerGID    int
	PruneGrace   time.Duration
	LockTimeout  time.Duration
	InputTimeout time.Duration
	CopyTimeout  time.Duration
	MaxCopyBytes int64
	Now          func() time.Time
	Ops          runtimeOps
}

const (
	defaultLockTimeout  = 30 * time.Second
	defaultInputTimeout = 5 * time.Minute
	defaultCopyTimeout  = 10 * time.Minute
)

func defaultConfig() Config {
	selfPath := ""
	if runtime.GOOS == "linux" {
		selfPath = "/proc/self/exe"
	}
	return Config{
		CurrentVersion: version.Version,
		Arch:           runtime.GOARCH,
		TargetPath:     launch.InstallPath(),
		SelfPath:       selfPath,
		Signers:        release.Signers,
		Namespace:      launch.Namespace(),
		BaseDir:        launch.SlotStateBaseDir(),
		SlotCount:      launch.SlotCount,
		SlotPrefix:     launch.SlotAccountPrefix(),
		PruneGrace:     time.Hour,
		LockTimeout:    defaultLockTimeout,
		Now:            time.Now,
		Ops:            defaultRuntimeOps(),
	}
}

func (c Config) baseDir() string {
	if c.BaseDir != "" {
		return c.BaseDir
	}
	return launch.SlotStateBaseDir()
}

func (c Config) storeDir() string    { return filepath.Join(c.baseDir(), "store") }
func (c Config) slotsDir() string    { return filepath.Join(c.baseDir(), "slots") }
func (c Config) sessionsDir() string { return filepath.Join(c.baseDir(), "sessions") }
func (c Config) vmsDir() string      { return filepath.Join(c.baseDir(), "vms") }

func (c Config) slotCount() int {
	if c.SlotCount > 0 {
		return c.SlotCount
	}
	return launch.SlotCount
}

func (c Config) slotName(idx int) string {
	prefix := c.SlotPrefix
	if prefix == "" {
		prefix = launch.SlotAccountPrefix()
	}
	return fmt.Sprintf("%s%02d", prefix, idx)
}

func (c Config) pruneGrace() time.Duration {
	if c.PruneGrace > 0 {
		return c.PruneGrace
	}
	return time.Hour
}

func (c Config) lockTimeout() time.Duration {
	if c.LockTimeout > 0 {
		return c.LockTimeout
	}
	return defaultLockTimeout
}

func (c Config) inputTimeout() time.Duration {
	if c.InputTimeout > 0 {
		return c.InputTimeout
	}
	return defaultInputTimeout
}

func (c Config) copyTimeout() time.Duration {
	if c.CopyTimeout > 0 {
		return c.CopyTimeout
	}
	return defaultCopyTimeout
}

func (c Config) maxCopyBytes() int64 {
	if c.MaxCopyBytes > 0 {
		return c.MaxCopyBytes
	}
	return int64(maxDiskMaxGiB) << 30
}

func (c Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c Config) runtimeOps() runtimeOps {
	if c.Ops != nil {
		return c.Ops
	}
	return defaultRuntimeOps()
}
