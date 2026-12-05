//go:build !unix

package none

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
)

const unsupportedErrMsg = "the none wall requires Linux or macOS. Try: run sessions on a Linux or macOS host"

func probeDriver() wall.Probe {
	return wall.Probe{
		Driver:  DriverName,
		Level:   wall.None,
		OK:      false,
		Version: version.Version,
		Reason:  "the none wall requires Linux or macOS",
	}
}

// Sandbox is the non-Unix stub for the unwalled driver.
type Sandbox struct {
	spec Spec
}

// NewSandbox creates a non-Unix stub sandbox.
func NewSandbox(spec Spec) *Sandbox { return &Sandbox{spec: spec} }

// Start refuses cleanly on non-Unix platforms.
func (*Sandbox) Start(context.Context) (net.Conn, error) {
	return nil, errors.New(unsupportedErrMsg)
}

// Stop is a no-op on non-Unix platforms.
func (*Sandbox) Stop(context.Context, time.Duration) error { return nil }

// Kill is a no-op on non-Unix platforms.
func (*Sandbox) Kill() error { return nil }

// Wait returns an error exit on non-Unix platforms.
func (*Sandbox) Wait() wall.Exit {
	return wall.Exit{Code: 1, Err: errors.New(unsupportedErrMsg)}
}

// Destroy is a no-op on non-Unix platforms.
func (*Sandbox) Destroy() error { return nil }

// Abilities reports no optional abilities on non-Unix platforms.
func (*Sandbox) Abilities() wall.Abilities { return wall.Abilities{} }

// Freeze refuses cleanly on non-Unix platforms.
func (*Sandbox) Freeze(context.Context) error {
	return errors.New(unsupportedErrMsg)
}

// Thaw is a no-op on non-Unix platforms.
func (*Sandbox) Thaw() error { return nil }

// ChildPID reports 0 on non-Unix platforms.
func (*Sandbox) ChildPID() int { return 0 }

// Stderr returns empty text on non-Unix platforms.
func (*Sandbox) Stderr() string { return "" }
