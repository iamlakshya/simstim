package host

import (
	"context"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// handleSandbox serves sandbox and runtime bridge requests. It reports whether
// it knew the request.
func (b *bridge) handleSandbox(ctx context.Context, req proto.Request) bool {
	switch req.Op {
	case api.OpSandboxProbe:
		var a api.SandboxProbeArgs
		if !b.decodeOptionalArgs(req, &a) {
			return true
		}
		b.reply(req.ID, CapabilityProbeContext(ctx, a.ReleaseURL), nil)
	case api.OpSandboxPrepare:
		b.handleSandboxPrepare(ctx, req)
	case api.OpArm:
		var a api.ArmArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		defer clear(a.Secrets)
		if !validID(a.ID) {
			b.reply(req.ID, nil, UserError("not_found", "no session "+a.ID, "List sessions to find its ID."))
			return true
		}
		if _, err := checkSecrets(a.Secrets); err != nil {
			b.reply(req.ID, nil, err)
			return true
		}
		res, err := HolderRequest(a.ID, api.OpArm, secretsMsg{Env: a.Secrets}, 5*time.Second) //nolint:contextcheck // HolderRequest carries a 5s timeout
		b.reply(req.ID, res, err)
	case api.OpRuntimeStatus:
		var a api.RuntimeStatusArgs
		if !b.decodeOptionalArgs(req, &a) {
			return true
		}
		res, err := runtimeStatusReportWith(b.transfers, a.Verify, a.Digests)
		b.reply(req.ID, res, err)
	case api.OpRuntimeFetch:
		var a api.RuntimeFetchArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		res, err := fetchRuntimeWith(ctx, b.transfers, a)
		b.reply(req.ID, res, err)
	case api.OpRuntimeInstall:
		var a api.RuntimeInstallArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		res, err := InstallRuntime(ctx, a)
		b.reply(req.ID, res, err)
	case api.OpFeedInstall:
		var a api.FeedInstallArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		res, err := InstallFeed(a)
		b.reply(req.ID, res, err)
	case api.OpSpawn:
		var a NewArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		v, err := SpawnInSandbox(a) //nolint:contextcheck // SpawnInSandbox manages bounded internal timeouts
		b.reply(req.ID, v, err)
	case api.OpRepoInfo:
		var a api.RepoInfoArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		info, err := RepoInfoForDir(a.Dir, a.Changes) //nolint:contextcheck // RepoInfoForDir uses bounded git timeouts
		b.reply(req.ID, info, err)
	case api.OpHostPurge:
		b.handleHostPurge(req) //nolint:contextcheck // Purge uses bounded internal timeouts
	case api.OpHostDrain:
		b.handleHostDrain(req) //nolint:contextcheck // SetDrain uses bounded place.lock wait
	case api.OpFork:
		var a api.ForkArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		defer clear(a.Secrets)
		res, err := Fork(a) //nolint:contextcheck // Fork manages bounded internal timeouts
		b.reply(req.ID, res, err)
	case api.OpCheckpoints:
		var a api.CheckpointsArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		res, err := ListCheckpoints(a) //nolint:contextcheck // ListCheckpoints uses bounded socket checks
		b.reply(req.ID, res, err)
	case api.OpRewind:
		var a api.RewindArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		defer clear(a.Secrets)
		res, err := Rewind(a) //nolint:contextcheck // Rewind manages bounded internal timeouts
		b.reply(req.ID, res, err)
	case api.OpHostFacts:
		b.reply(req.ID, Facts(), nil) //nolint:contextcheck // Facts uses bounded internal probes
	default:
		return false
	}
	return true
}

func (b *bridge) handleSandboxPrepare(ctx context.Context, req proto.Request) {
	var a api.PrepareArgs
	if !b.decodeOptionalArgs(req, &a) {
		return
	}
	res, err := PrepareSandbox(withRuntimeTransfers(ctx, b.transfers), a)
	b.reply(req.ID, res, err)
}

func (b *bridge) handleHostPurge(req proto.Request) {
	var a api.PurgeArgs
	if !b.decodeOptionalArgs(req, &a) {
		return
	}
	res, err := Purge(a)
	b.reply(req.ID, res, err)
}

func (b *bridge) handleHostDrain(req proto.Request) {
	var a api.DrainArgs
	if !b.decodeArgs(req, &a) {
		return
	}
	res, err := SetDrain(a.On, a.Reason)
	b.reply(req.ID, res, err)
}
