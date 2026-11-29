package host

import (
	"context"
	"encoding/json"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// sandboxFeatures are the bridge features for sandboxes, runtime delivery,
// registry feed updates and host purge (isolation spec 7.11, 10.5, 14.9.3 and 14.12).
var sandboxFeatures = []string{"sandbox", "arm", "runtime", "spawn", "feed", api.FeaturePurge}

func init() { Features = append(Features, sandboxFeatures...) }

// handleSandbox serves sandbox and runtime bridge requests. It reports whether
// it knew the request.
func (b *bridge) handleSandbox(req proto.Request) bool {
	switch req.Op {
	case "sandbox.probe":
		var a struct {
			ReleaseURL string `json:"release_url"`
		}
		if len(req.Args) > 0 {
			if err := json.Unmarshal(req.Args, &a); err != nil {
				b.reply(req.ID, nil, UserError("bad_request", "the sandbox.probe request is not valid JSON", "Update the client."))
				return true
			}
		}
		b.reply(req.ID, CapabilityProbe(a.ReleaseURL), nil)
	case "arm":
		var a struct {
			ID      string                `json:"id"`
			Secrets map[string]api.Secret `json:"secrets"`
		}
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the arm request is not valid JSON", "Update the client."))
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
		res, err := HolderRequest(a.ID, "arm", secretsMsg{Env: a.Secrets}, 5*time.Second)
		b.reply(req.ID, res, err)
	case "runtime.status":
		var a api.RuntimeStatusArgs
		if len(req.Args) > 0 {
			if err := json.Unmarshal(req.Args, &a); err != nil {
				b.reply(req.ID, nil, UserError("bad_request", "the runtime.status request is not valid JSON", "Update the client."))
				return true
			}
		}
		b.reply(req.ID, RuntimeStatusReportWith(a.Verify, a.Digests), nil)
	case "runtime.fetch":
		var a api.RuntimeFetchArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the runtime.fetch request is not valid JSON", "Update the client."))
			return true
		}
		res, err := FetchRuntime(context.Background(), a)
		b.reply(req.ID, res, err)
	case "runtime.install":
		var a api.RuntimeInstallArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the runtime.install request is not valid JSON", "Update the client."))
			return true
		}
		res, err := InstallRuntime(a)
		b.reply(req.ID, res, err)
	case "feed.install":
		var a api.FeedInstallArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the feed.install request is not valid JSON", "Update the client."))
			return true
		}
		res, err := InstallFeed(a)
		b.reply(req.ID, res, err)
	case "spawn":
		var a NewArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the spawn request is not valid JSON", "Update the client."))
			return true
		}
		v, err := SpawnInSandbox(a)
		b.reply(req.ID, v, err)
	case "repo.info":
		var a api.RepoInfoArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the repo.info request is not valid JSON", "Update the client."))
			return true
		}
		info, err := RepoInfoForDir(a.Dir, a.Changes)
		b.reply(req.ID, info, err)
	case "host.purge":
		var a api.PurgeArgs
		if len(req.Args) > 0 {
			if err := json.Unmarshal(req.Args, &a); err != nil {
				b.reply(req.ID, nil, UserError("bad_request", "the host.purge request is not valid JSON", "Update the client."))
				return true
			}
		}
		res, err := Purge(a)
		b.reply(req.ID, res, err)
	default:
		return false
	}
	return true
}
