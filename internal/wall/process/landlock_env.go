package process

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/iamlakshya/simstim/internal/brand"
)

// LandlockConfig lists the paths allowed once Landlock is enforced inside the
// process-wall sandbox. Paths outside these rules cannot be written (and
// outside RODirs cannot be read).
type LandlockConfig struct {
	RODirs  []string `json:"ro_dirs,omitempty"`
	RWDirs  []string `json:"rw_dirs,omitempty"`
	RWFiles []string `json:"rw_files,omitempty"`
}

// LandlockEnvVar is the environment variable carrying the JSON-encoded
// LandlockConfig into guest init so it can apply Landlock before reading fd 3.
func LandlockEnvVar() string { return brand.Env("WALL_LANDLOCK") }

// EncodeLandlockEnv serialises cfg for passing via LandlockEnvVar().
func EncodeLandlockEnv(cfg LandlockConfig) (string, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("encode landlock config: %w", err)
	}
	return string(b), nil
}

// LandlockFromEnv decodes LandlockConfig from the process environment. ok is
// false when the variable is unset (for example in the unwalled plain driver).
func LandlockFromEnv() (cfg LandlockConfig, ok bool, err error) {
	raw := os.Getenv(LandlockEnvVar())
	if raw == "" {
		return LandlockConfig{}, false, nil
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return LandlockConfig{}, true, fmt.Errorf("decode %s: %w. Try: restart the session", LandlockEnvVar(), err)
	}
	return cfg, true, nil
}

func buildLandlockConfig(spec Spec, guestRun, guestHome string, fsOps planFS) LandlockConfig {
	rwDirs := make([]string, 0, 5+len(spec.ExtraRW))
	var rwFiles []string
	rwDirs = append(rwDirs,
		spec.WorkspaceGuest,
		guestHome,
		"/tmp",
		"/var/tmp",
		guestRun,
	)
	for _, m := range spec.ExtraRW {
		if fi, err := fsOps.stat(m.Source); err == nil && !fi.IsDir() {
			rwFiles = append(rwFiles, m.Dest)
			continue
		}
		rwDirs = append(rwDirs, m.Dest)
	}
	return LandlockConfig{
		// The mount namespace mounts the session image read-only at / and hides
		// host home, host runtime sockets, host /usr and foreign sessions.
		// Allowing read-only on "/" permits directory listings and reading the
		// image and mounted agent trees while blocking every write outside
		// rwDirs and /dev/{pts,shm,null,...}.
		RODirs:  []string{"/"},
		RWDirs:  rwDirs,
		RWFiles: rwFiles,
	}
}
