package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
)

// processWallBlockedByContainer reports whether the current Linux environment
// blocks the process wall probe even with a working bwrap on PATH (for example
// Docker's default seccomp profile blocking SYS_SECCOMP, or a kernel without
// Landlock).
func processWallBlockedByContainer() (string, bool) {
	probes := wall.ProbeDrivers(context.Background(), host.AllWallDrivers())
	if wall.Best(probes) >= wall.Process {
		return "", false
	}
	for _, p := range probes {
		if p.Driver != "process" {
			continue
		}
		if p.Facts["seccomp"] == "false" || p.Facts["landlock_abi"] == "0" ||
			(p.Facts["apparmor_userns"] == "true" && p.Facts["bwrap"] == "/usr/bin/bwrap") {
			return p.Reason, true
		}
	}
	return "", false
}

func TestHostSetFloor(t *testing.T) {
	th := newTestHost(t)

	// Setting floor above what the host supports fails with exit code 5 (wall_floor).
	got, code := lineErr(t, "host", "set", "box", "floor=microvm")
	if code != 5 || !strings.Contains(got, "cannot be microvm") {
		t.Errorf("host set floor=microvm: exit %d\n%s", code, got)
	}

	// Bad values and unknown keys fail with exit code 2 and suggestions.
	if got, code := lineErr(t, "host", "set", "box", "floor=bogus"); code != 2 || !strings.Contains(got, "unknown wall level") {
		t.Errorf("host set floor=bogus: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "set", "box", "flor=none"); code != 2 || !strings.Contains(got, `Did you mean "floor"?`) {
		t.Errorf("host set flor=none: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "host", "set", "box"); code != 2 || !strings.Contains(got, "needs a setting") {
		t.Errorf("host set without pairs: exit %d\n%s", code, got)
	}

	// floor=none succeeds on any host.
	if msg := okSaid(t, "host", "set", "box", "floor=none"); !strings.Contains(msg, "box: floor none → none.") {
		t.Errorf("host set floor=none = %q", msg)
	}
	if h, err := client.FindHost("box"); err != nil || h.WallFloor != "none" {
		t.Errorf("saved floor = %q, %v", h.WallFloor, err)
	}

	// With a working bwrap on PATH on Linux (where Landlock and seccomp work),
	// floor=process succeeds and writes wall_floor = "process" to hosts.toml.
	if runtime.GOOS == "linux" {
		th.h.Script("bwrap", `[ "$1" = --version ] && echo "bubblewrap 0.11.0"; exit 0`)
		t.Setenv("PATH", filepath.Join(th.h.Root, "bin")+":"+os.Getenv("PATH"))
		if reason, blocked := processWallBlockedByContainer(); blocked {
			t.Skipf("process wall unavailable in this environment: %s", reason)
		}

		// Confirm re-probing overwrites the stale walls.json cache.
		msg := okSaid(t, "host", "set", "box", "floor=process")
		if !strings.Contains(msg, "box: floor none → process.") {
			t.Errorf("host set floor=process = %q", msg)
		}
		h, err := client.FindHost("box")
		if err != nil || h.WallFloor != "process" {
			t.Fatalf("saved floor = %q, %v", h.WallFloor, err)
		}
		cached, okCache := wall.ReadCache(paths.WallProbes(), host.BootID(), version.Version)
		if !okCache || wall.Best(cached) != wall.Process {
			t.Errorf("walls.json cache was not refreshed after bwrap became available: ok=%v best=%v", okCache, wall.Best(cached))
		}
	}
}

func TestHostAddPinsBestFloor(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process wall probe requires Linux")
	}
	th := newTestHost(t)
	th.h.Script("bwrap", `[ "$1" = --version ] && echo "bubblewrap 0.11.0"; exit 0`)
	t.Setenv("PATH", filepath.Join(th.h.Root, "bin")+":"+os.Getenv("PATH"))
	if reason, blocked := processWallBlockedByContainer(); blocked {
		t.Skipf("process wall unavailable in this environment: %s", reason)
	}
	th.h.Install(client.HelperVersion(), "")

	oldBoot := prepareSandboxBoot
	prepareSandboxBoot = func(_ context.Context, _ *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
		return api.PrepareResult{Level: a.Level, Driver: "process", BootMS: 42, Arch: runtime.GOARCH}, nil
	}
	t.Cleanup(func() { prepareSandboxBoot = oldBoot })

	added := th.ch
	added.Name = "pinned"
	added.WallFloor = ""
	ctx := context.Background()
	out, err := said(t, func() error { return addHost(ctx, quietPrompts(), added, true) })
	if err != nil {
		t.Fatalf("addHost: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Sandboxes on pinned:") || !strings.Contains(out, "process walls ready:") || !strings.Contains(out, "Floor: process") {
		t.Errorf("addHost output:\n%s", out)
	}
	h, err := client.FindHost("pinned")
	if err != nil || h.WallFloor != "process" || h.Prepared == nil || h.Prepared.Level != "process" {
		t.Errorf("pinned floor = %q, prepared = %+v, err = %v", h.WallFloor, h.Prepared, err)
	}

	// Lower floor named by user is kept.
	lower := th.ch
	lower.Name = "lower"
	lower.WallFloor = "none"
	if _, err := said(t, func() error { return addHost(ctx, quietPrompts(), lower, true) }); err != nil {
		t.Fatalf("addHost --floor none: %v", err)
	}
	if h, err := client.FindHost("lower"); err != nil || h.WallFloor != "none" {
		t.Errorf("lower floor = %q, %v", h.WallFloor, err)
	}

	// Floor above host capability prints the Sandboxes block, refuses to save,
	// and suggests --floor rather than host doctor for the unsaved host.
	tooHigh := th.ch
	tooHigh.Name = "too-high"
	tooHigh.WallFloor = "microvm"
	highOut, highErr := said(t, func() error { return addHost(ctx, quietPrompts(), tooHigh, true) })
	var ue *client.UserError
	if !errors.As(highErr, &ue) || ue.Code != "wall_floor" {
		t.Fatalf("addHost --floor microvm err = %v, want wall_floor", highErr)
	}
	if !strings.Contains(highOut, "Sandboxes on too-high:") {
		t.Errorf("addHost --floor microvm output lacks Sandboxes block:\n%s", highOut)
	}
	if !strings.Contains(ue.Hint, "--floor process") || strings.Contains(ue.Hint, "host doctor") {
		t.Errorf("addHost --floor microvm hint = %q, want --floor process without host doctor", ue.Hint)
	}
	if _, err := client.FindHost("too-high"); err == nil {
		t.Errorf("too-high should not be saved when --floor fails")
	}
}
