package client

import (
	"context"
	"os/exec"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// HostInfo is the host doctor's report.
type HostInfo = api.HostInfo

func (c *Conn) requireFeature(feature, purpose, code string) error {
	if c.HasFeature(feature) {
		return nil
	}
	return helperOldError(c.Host.Name, purpose, code)
}

func helperOldError(hostName, purpose, code string) *UserError {
	return &UserError{
		Msg:  "the helper on " + hostName + " is too old " + purpose,
		Hint: brand.Name + " host upgrade " + ShellQuote(hostName),
		Code: code,
	}
}

// Doctor asks the host to check itself.
func (c *Conn) Doctor(ctx context.Context) (HostInfo, error) {
	var d HostInfo
	err := c.Call(ctx, api.OpDoctor, nil, &d)
	return d, err
}

// Facts asks the host for its read-only placement facts (isolation spec 14.10.2).
func (c *Conn) Facts(ctx context.Context) (api.HostFacts, error) {
	var out api.HostFacts
	err := c.Call(ctx, api.OpHostFacts, nil, &out)
	return out, err
}

// Drain turns host draining on with reason, or off when on is false
// (isolation spec 14.11.3).
func (c *Conn) Drain(ctx context.Context, on bool, reason string) (api.DrainResult, error) {
	if err := c.requireFeature(api.FeatureDrain, "for host drain", "helper_old"); err != nil {
		return api.DrainResult{}, err
	}
	var out api.DrainResult
	err := c.Call(ctx, api.OpHostDrain, api.DrainArgs{On: on, Reason: reason}, &out)
	return out, err
}

// CapProbe runs the host's read-only sandbox probe (isolation spec 14.3).
// A helper without the "sandbox" feature fails with wall_helper_old.
func (c *Conn) CapProbe(ctx context.Context, releaseURL string) (api.CapProbe, error) {
	if err := c.requireFeature("sandbox", "for sandboxes", "wall_helper_old"); err != nil {
		return api.CapProbe{}, err
	}
	var args any
	if releaseURL != "" {
		args = api.SandboxProbeArgs{ReleaseURL: releaseURL}
	}
	var out api.CapProbe
	err := c.Call(ctx, api.OpSandboxProbe, args, &out)
	return out, err
}

// Prepare runs the host's sandbox.prepare test boot at the host's best ready
// wall level (or a.Level when set) and returns its boot time (isolation spec
// 14.3). A helper without the "sandbox.prepare" feature fails with
// wall_helper_old.
func (c *Conn) Prepare(ctx context.Context, a api.PrepareArgs) (api.PrepareResult, error) {
	if err := c.requireFeature(api.FeaturePrepare, "for sandbox test boots", "wall_helper_old"); err != nil {
		return api.PrepareResult{}, err
	}
	var out api.PrepareResult
	err := c.Call(ctx, api.OpSandboxPrepare, a, &out)
	return CleanPrepareResult(out), err
}

// SetupResult reports what host setup did.
type SetupResult = api.SetupResult

const setupInfocmpTimeout = 3 * time.Second

// Setup turns on linger and installs this terminal's terminfo on the host.
func (c *Conn) Setup(ctx context.Context) (SetupResult, error) {
	args := api.SetupArgs{Linger: true, Terminfo: map[string]string{}}
	if t := storeFromContext(ctx).Getenv("TERM"); t != "" && t != "xterm-256color" && t != "xterm" {
		icCtx, cancel := context.WithTimeout(ctx, setupInfocmpTimeout)
		// TERM is passed after "--" as one argument to infocmp, never to a shell.
		cmd := exec.CommandContext(icCtx, "infocmp", "-x", "--", t) //nolint:gosec // G204/G702: see above
		cmd.WaitDelay = time.Second
		src, err := runBoundedOutput(cmd, maxLocalCmdOutputBytes)
		cancel()
		if err != nil {
			DebugLog().Debug("infocmp failed; skipping local terminfo upload", "term", t, "err", err)
		} else if len(src) > 0 {
			args.Terminfo[t] = string(src)
		}
	}
	var r SetupResult
	err := c.Call(ctx, api.OpSetup, args, &r)
	return r, err
}

// FoldersResult is what the new-session dialog completes folders from.
type FoldersResult = api.FoldersResult

// Folders completes a folder path on the host and suggests recent folders and repositories.
func (c *Conn) Folders(ctx context.Context, prefix string) (FoldersResult, error) {
	var r FoldersResult
	err := c.Call(ctx, api.OpFolders, api.FoldersArgs{Prefix: prefix, Limit: 12}, &r)
	return r, err
}

// PurgeResult reports what host.purge removed and what remains on the host.
type PurgeResult = api.PurgeResult

// Purge removes everything the helper put on the host (isolation spec 14.12).
// A helper without the "purge" feature fails with wall_helper_old.
func (c *Conn) Purge(ctx context.Context, a api.PurgeArgs) (PurgeResult, error) {
	if err := c.requireFeature(api.FeaturePurge, "for host rm --purge", "wall_helper_old"); err != nil {
		return PurgeResult{}, err
	}
	var res PurgeResult
	err := c.Call(ctx, api.OpHostPurge, a, &res)
	return res, err
}
