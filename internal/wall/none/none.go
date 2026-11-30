// Package none implements the unwalled wall driver ("none", level None,
// isolation spec 21.6). It runs an unwalled session on the supervisor's path
// (supervisor, internal/link and guest init) without creating namespaces or
// loading Landlock or seccomp filters.
package none

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
)

// DriverName is the registered wall.Driver name for the unwalled driver.
const DriverName = api.LevelNone

const savedSpecName = "none-wall.json"

func init() {
	wall.Register(Driver{})
}

// Driver implements wall.Driver for level None (isolation spec 21.6).
type Driver struct{}

// Name returns "none".
func (Driver) Name() string { return DriverName }

// Level returns wall.None.
func (Driver) Level() wall.Level { return wall.None }

// Probe passes on every host that runs sessions today (isolation spec 21.6).
func (Driver) Probe(context.Context) wall.Probe {
	return wall.Probe{
		Driver:  DriverName,
		Level:   wall.None,
		OK:      true,
		Version: version.Version,
	}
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
	b, err := json.MarshalIndent(ns, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode none wall spec: %w. Try: start the session again", err)
	}
	root, err := os.OpenRoot(spec.SessionDir)
	if err != nil {
		return nil, fmt.Errorf("open session dir %s: %w. Try: check permissions on the state directory", spec.SessionDir, err)
	}
	defer root.Close()
	if err := root.WriteFile(savedSpecName, append(b, '\n'), 0o600); err != nil {
		return nil, fmt.Errorf("save %s: %w. Try: check free space and permissions on the host", savedSpecName, err)
	}
	return NewSandbox(ns), nil
}

// Open reopens a previously prepared none-driver sandbox from sessionDir.
func (Driver) Open(_ context.Context, sessionDir string) (wall.Sandbox, error) {
	root, err := os.OpenRoot(sessionDir)
	if err != nil {
		return nil, fmt.Errorf("open session dir %s: %w. Try: check that the session still exists", sessionDir, err)
	}
	defer root.Close()
	b, err := root.ReadFile(savedSpecName)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w. Try: start a new session", savedSpecName, err)
	}
	var ns Spec
	if err := json.Unmarshal(b, &ns); err != nil {
		return nil, fmt.Errorf("decode %s: %w. Try: start a new session", savedSpecName, err)
	}
	return NewSandbox(ns), nil
}
