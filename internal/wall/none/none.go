// Package none implements the unwalled wall driver ("none", level None,
// isolation spec 21.6). It runs an unwalled session on the supervisor's path
// (supervisor, internal/link and guest init) without creating namespaces or
// loading Landlock or seccomp filters.
package none

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
)

// DriverName is the registered wall.Driver name for the unwalled driver.
const DriverName = api.LevelNone

const savedSpecName = "none-wall.json"

// Spec holds the minimal parameters needed to start guest init in unwalled mode.
type Spec struct {
	SessionID string `json:"session_id"`
	HelperExe string `json:"helper_exe,omitempty"`
	RunDir    string `json:"run_dir,omitempty"`
}

var _ wall.Sandbox = (*Sandbox)(nil)

// Driver implements wall.Driver for level None (isolation spec 21.6).
type Driver struct{}

// Name returns "none".
func (Driver) Name() string { return DriverName }

// Level returns wall.None.
func (Driver) Level() wall.Level { return wall.None }

// Probe passes on every Unix host that runs sessions today (isolation spec 21.6).
func (Driver) Probe(context.Context) wall.Probe {
	return probeDriver()
}

// Prepare ensures the session folder exists and records the none driver's spec.
// It makes no clone and no seed bundle (isolation spec 21.6).
func (Driver) Prepare(_ context.Context, spec wall.Spec) (wall.Sandbox, error) {
	if strings.TrimSpace(spec.ID) == "" || strings.TrimSpace(spec.SessionDir) == "" {
		return nil, errors.New("none wall: ID and SessionDir are required. Try: start sessions through the host helper")
	}
	if err := paths.EnsurePrivateDir(spec.SessionDir); err != nil {
		return nil, err
	}
	ns := Spec{
		SessionID: spec.ID,
		HelperExe: spec.Helper,
		RunDir:    paths.GuestRuntimeDir(spec.ID),
	}
	if err := wall.WriteJSONAtomic(filepath.Join(spec.SessionDir, savedSpecName), ns, 0o600); err != nil {
		return nil, fmt.Errorf("save %s: %w. Try: check free space and permissions on the host", savedSpecName, err)
	}
	return NewSandbox(ns), nil
}

// Open reopens a previously prepared none-driver sandbox from sessionDir.
func (Driver) Open(_ context.Context, sessionDir string) (wall.Sandbox, error) {
	var ns Spec
	if err := wall.ReadJSON(sessionDir, savedSpecName, &ns); err != nil {
		return nil, err
	}
	return NewSandbox(ns), nil
}
