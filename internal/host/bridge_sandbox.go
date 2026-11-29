package host

import (
	"context"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// sandboxFeatures are the bridge features for sandboxes, runtime delivery,
// registry feed updates, host purge, drain, fork, rewind and host facts
// (isolation spec 6.5, 7.11, 10.5, 14.3, 14.9.3, 14.10, 14.11.3 and 14.12).
var sandboxFeatures = []string{"sandbox", api.FeaturePrepare, "arm", "runtime", "spawn", "feed", api.FeaturePurge, api.FeatureDrain, api.FeatureFork, api.FeatureRewind, api.FeatureFacts}

func init() { Features = append(Features, sandboxFeatures...) }

// handleSandbox serves sandbox and runtime bridge requests. It reports whether
// it knew the request.
func (b *bridge) handleSandbox(req proto.Request) bool {
	switch req.Op {
	case api.OpSandboxProbe:
		var a api.SandboxProbeArgs
		if !b.decodeOptionalArgs(req, &a) {
			return true
		}
		b.reply(req.ID, CapabilityProbe(a.ReleaseURL), nil)
	case api.OpSandboxPrepare:
		b.handleSandboxPrepare(req)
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
		res, err := HolderRequest(a.ID, api.OpArm, secretsMsg{Env: a.Secrets}, 5*time.Second)
		b.reply(req.ID, res, err)
	case api.OpRuntimeStatus:
		var a api.RuntimeStatusArgs
		if !b.decodeOptionalArgs(req, &a) {
			return true
		}
		b.reply(req.ID, RuntimeStatusReportWith(a.Verify, a.Digests), nil)
	case api.OpRuntimeFetch:
		var a api.RuntimeFetchArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		res, err := FetchRuntime(context.Background(), a)
		b.reply(req.ID, res, err)
	case api.OpRuntimeInstall:
		var a api.RuntimeInstallArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		res, err := InstallRuntime(a)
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
		v, err := SpawnInSandbox(a)
		b.reply(req.ID, v, err)
	case api.OpRepoInfo:
		var a api.RepoInfoArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		info, err := RepoInfoForDir(a.Dir, a.Changes)
		b.reply(req.ID, info, err)
	case api.OpHostPurge:
		b.handleHostPurge(req)
	case api.OpHostDrain:
		b.handleHostDrain(req)
	case api.OpFork:
		var a api.ForkArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		defer clear(a.Secrets)
		res, err := Fork(a)
		b.reply(req.ID, res, err)
	case api.OpCheckpoints:
		var a api.CheckpointsArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		res, err := ListCheckpoints(a)
		b.reply(req.ID, res, err)
	case api.OpRewind:
		var a api.RewindArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		defer clear(a.Secrets)
		res, err := Rewind(a)
		b.reply(req.ID, res, err)
	case api.OpHostFacts:
		b.reply(req.ID, Facts(), nil)
	default:
		return false
	}
	return true
}

func (b *bridge) handleSandboxPrepare(req proto.Request) {
	var a api.PrepareArgs
	if !b.decodeOptionalArgs(req, &a) {
		return
	}
	ctx := b.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	res, err := PrepareSandbox(ctx, a)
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
