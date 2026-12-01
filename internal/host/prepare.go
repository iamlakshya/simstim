package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall"
)

var (
	// prepareBootTimeout bounds the sandbox.prepare test boot (spec 14.3).
	prepareBootTimeout = 60 * time.Second
	// preparePollInterval is how often waitPrepareBoot inspects the manifest.
	preparePollInterval = 25 * time.Millisecond

	// Test seams for PrepareSandbox.
	prepareProbeFunc       = func(context.Context) api.CapProbe { return CapabilityProbe("") }
	prepareNewWalled       = newWalled
	prepareStartProc       = startSessionProcContext
	preparePullImage       = PullImage
	prepareHasMicroVMImage = func(query string) bool { _, err := resolveMicroVMImage(query); return err == nil }
	prepareCleanupSession  = cleanupPrepareSession
)

// PrepareSandbox implements the sandbox.prepare test boot (isolation spec 14.3).
// It starts one 512 MiB / 1 CPU sandbox with the locked preset, no secrets and
// no seed running `true`, measures its boot time, and always destroys the
// sandbox and its folder on success, failure, timeout or client disconnect. It
// never increments sandboxes-started.
func PrepareSandbox(ctx context.Context, a api.PrepareArgs) (api.PrepareResult, error) {
	if err := CheckCaller(); err != nil {
		return api.PrepareResult{}, err
	}
	pctx, cancel := context.WithTimeout(ctx, prepareBootTimeout)
	defer cancel()

	probe := prepareProbeFunc(pctx)
	level, err := resolvePrepareLevel(a.Level, probe)
	if err != nil {
		return api.PrepareResult{}, err
	}
	res := api.PrepareResult{
		Level:    level,
		Driver:   readyDriverForLevel(probe, level),
		Arch:     probe.Arch,
		MemTotal: probe.MemTotal,
	}
	if len(probe.Runtimes) > 0 {
		res.Runtime = probe.Runtimes[len(probe.Runtimes)-1]
	}
	if level == api.LevelNone {
		res.Skipped = true
		return res, nil
	}
	if err := pctx.Err(); err != nil {
		return api.PrepareResult{}, prepareBootError(err, level)
	}
	if level == api.LevelMicroVM && !prepareHasMicroVMImage(a.Image) {
		imgRef := strings.TrimSpace(a.Image)
		if imgRef == "" {
			imgRef = "default"
		}
		if _, err := preparePullImage(pctx, api.ImagePullArgs{Ref: imgRef, Arch: runtime.GOARCH}); err != nil {
			return api.PrepareResult{}, prepareBootError(err, level)
		}
	}

	start := time.Now()
	info, err := prepareNewWalled(NewArgs{
		Wall:       level,
		Agent:      "shell",
		Argv:       []string{"true"},
		Name:       "prepare-test",
		MemoryMax:  512 << 20,
		CPUs:       1,
		Preset:     string(egress.PresetLocked),
		Image:      strings.TrimSpace(a.Image),
		DeferStart: true,
	})
	if err != nil {
		return api.PrepareResult{}, prepareBootError(err, level)
	}
	id := info.ID
	defer prepareCleanupSession(id)

	if err := pctx.Err(); err != nil {
		return api.PrepareResult{}, prepareBootError(err, level)
	}

	m, err := LoadManifest(id)
	if err != nil {
		return api.PrepareResult{}, prepareBootError(err, level)
	}
	if m.Wall != nil {
		if m.Wall.Driver != "" {
			res.Driver = m.Wall.Driver
		}
		if m.Wall.Runtime != "" {
			res.Runtime = m.Wall.Runtime
		}
	}
	m.Status = Status{State: StateStarting, Since: time.Now().UTC()}
	if err := m.Save(); err != nil {
		return api.PrepareResult{}, prepareBootError(err, level)
	}

	mStart := *m
	if err := prepareStartProc(pctx, &mStart); err != nil {
		return api.PrepareResult{}, prepareBootError(err, level)
	}

	if err := waitPrepareBoot(pctx, id); err != nil {
		return api.PrepareResult{}, prepareBootError(err, level)
	}
	res.BootMS = time.Since(start).Milliseconds()
	return res, nil
}

func resolvePrepareLevel(requested string, probe api.CapProbe) (string, error) {
	if s := strings.TrimSpace(requested); s != "" {
		lvl, err := wall.ParseLevel(s)
		if err != nil {
			return "", UserError("bad_value", err.Error(), "Pass none, process, gvisor or microvm.")
		}
		return lvl.String(), nil
	}
	nowLevel, _ := api.LevelsFor(probe, api.RuntimeStatus{})
	if nowLevel == "" {
		return api.LevelNone, nil
	}
	return nowLevel, nil
}

func readyDriverForLevel(probe api.CapProbe, level string) string {
	for _, w := range probe.Walls {
		if w.Level == level && w.OK && w.Driver != "" {
			return w.Driver
		}
	}
	return ""
}

const (
	prepareMaxManifestErrs = 3
	prepareMaxMissingErrs  = 5
)

func waitPrepareBoot(ctx context.Context, id string) error {
	ticker := time.NewTicker(preparePollInterval)
	defer ticker.Stop()
	consecutiveErrs := 0
	var lastErr error
	for {
		m, err := LoadManifest(id)
		if err == nil {
			consecutiveErrs = 0
			lastErr = nil
			switch {
			case m.Run.AgentPID != 0:
				return nil
			case m.Status.State == StateExited:
				if m.Status.ExitCode == nil || *m.Status.ExitCode == 0 {
					return nil
				}
				return fmt.Errorf("test sandbox exited with code %d", *m.Status.ExitCode)
			case m.Status.State == StateErrored:
				return erroredStartError(m, sessionLogPath(m), 0)
			case m.Status.State == StateLost, m.Status.State == StateStopped:
				if r := strings.TrimSpace(m.Status.Reason); r != "" {
					return errors.New(r)
				}
				return fmt.Errorf("test sandbox ended in state %s", m.Status.State)
			}
		} else {
			consecutiveErrs++
			lastErr = err
			limit := prepareMaxManifestErrs
			if errors.Is(err, os.ErrNotExist) {
				limit = prepareMaxMissingErrs
			}
			if consecutiveErrs >= limit {
				return fmt.Errorf("test sandbox manifest unreadable: %w", err)
			}
		}
		select {
		case <-ctx.Done():
			if lastErr != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return fmt.Errorf("test sandbox manifest unreadable: %w", lastErr)
			}
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func cleanupPrepareSession(id string) {
	if id == "" || !validID(id) {
		return
	}
	_ = deleteSession(id, nil, &DeleteResult{})
	// Ensure a systemd unit that started before the manifest recorded m.Run.Unit
	// is also stopped cleanly.
	if SystemdUser() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = systemctl(sctx, "stop", UnitName(id))
		cancel()
	}
	_ = removeSessionDir(paths.SessionDir(id))
	cleanWalledRuntimeFiles(id)
}

func prepareBootError(err error, level string) *proto.Error {
	hint := "Run `" + brand.Name + " host doctor <host>` to check what stopped the sandbox."
	if errors.Is(err, context.DeadlineExceeded) {
		return UserError(api.CodeSandboxBoot,
			fmt.Sprintf("the %s test sandbox did not boot within %s", level, prepareBootTimeout),
			hint)
	}
	if errors.Is(err, context.Canceled) {
		return UserError(api.CodeSandboxBoot,
			fmt.Sprintf("the %s test sandbox was cancelled before it booted", level),
			hint)
	}
	var pe *proto.Error
	if errors.As(err, &pe) && pe != nil {
		msg := strings.TrimSpace(pe.Message)
		if msg == "" {
			msg = fmt.Sprintf("the %s test sandbox failed to boot", level)
		}
		if pe.Hint != "" {
			hint = pe.Hint
		}
		return UserError(api.CodeSandboxBoot, msg, hint)
	}
	msg := strings.TrimSpace(err.Error())
	if msg == "" {
		msg = fmt.Sprintf("the %s test sandbox failed to boot", level)
	}
	if before, after, ok := strings.Cut(msg, ". Try: "); ok && before != "" && after != "" {
		return UserError(api.CodeSandboxBoot, before, after)
	}
	return UserError(api.CodeSandboxBoot, msg, hint)
}
