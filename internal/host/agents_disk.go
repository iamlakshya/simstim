package host

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/image"
)

func hostAgentsDiskOptions() image.AgentsDiskOptions {
	return image.AgentsDiskOptions{
		AllowExt4Fallback: true,
	}
}

// EnsureAgentsDisk returns the host's newest read-only agents disk built from
// verified pinned agent releases cached in the artefact store (decision 0061,
// spec 20.4). Nothing is read from ~/.local or host PATH.
func EnsureAgentsDisk(ctx context.Context) (rec api.AgentsDiskRecord, rebuilt bool, err error) {
	return EnsureAgentsDiskFor(ctx)
}

// EnsureAgentsDiskFor ensures each named agent kind (when non-empty) is
// downloaded and verified in the artefact store, includes all other cached
// pinned agents for this architecture, and returns the read-only agents disk.
func EnsureAgentsDiskFor(ctx context.Context, ensureKinds ...string) (rec api.AgentsDiskRecord, rebuilt bool, err error) {
	sources, err := PinnedAgentSources(ctx, runtime.GOARCH, ensureKinds...)
	if err != nil {
		return api.AgentsDiskRecord{}, false, err
	}
	if len(sources) == 0 {
		return api.AgentsDiskRecord{}, false, UserError(
			"no_agents",
			"no pinned agent releases are cached on this host yet",
			"Start a walled session with a pinned agent (such as claude or codex) to fetch and verify it first.",
		)
	}
	rec, rebuilt, err = ImageStore().EnsureAgentsDisk(ctx, sources, hostAgentsDiskOptions())
	return rec, rebuilt, imageProtoError(err)
}

// AttachAgentsDisk prepares the host's read-only agents disk for a microvm
// session start, records its SHA-256 digest on the trusted manifest (m.Agents),
// and returns the host path to pass read-only to the VMM (spec 20.4).
// Running sandboxes keep their recorded digest until their next start.
func AttachAgentsDisk(ctx context.Context, m *Manifest) (string, error) {
	var ensureKinds []string
	if kind := agentsDiskEnsureKind(m); kind != "" {
		ensureKinds = append(ensureKinds, kind)
	}
	rec, _, err := EnsureAgentsDiskFor(ctx, ensureKinds...)
	if err != nil {
		return "", err
	}
	if m != nil {
		m.Agents = rec.Digest
	}
	return rec.Path, nil
}

// agentsDiskEnsureKind returns the agent kind that must be present on the
// read-only agents disk for m, or "" when m runs a custom command or a
// table row that does not require a pinned agent binary (such as a shell).
func agentsDiskEnsureKind(m *Manifest) string {
	if m == nil || m.Agent.Kind == "" || len(m.Agent.Command) > 0 {
		return ""
	}
	ag, ok := agents.Find(m.Agent.Kind)
	if !ok || ag.IsShell {
		return ""
	}
	return ag.Kind
}

// AgentsDiskPath resolves a pinned agents disk digest (from Manifest.Agents)
// inside the host's image store without rebuilding.
func AgentsDiskPath(digest string) (string, error) {
	p, err := ImageStore().ResolveAgentsDisk(digest)
	return p, imageProtoError(err)
}

// AgentsDiskCheck reports the status of the host's read-only agents disk for
// host doctor when one has been built on this host.
func AgentsDiskCheck() []Check {
	store := ImageStore()
	rec, err := store.LatestAgentsDisk()
	if err != nil {
		return nil
	}
	if _, serr := os.Stat(rec.Path); serr != nil {
		return []Check{{
			ID:     "agents-disk",
			Name:   "agents disk",
			OK:     false,
			Detail: fmt.Sprintf("latest record %s is missing its image file", shortAgentsDigest(rec.Digest)),
			Fix:    "Start a walled session with a pinned agent or rebuild the agents disk on this host.",
		}}
	}
	format := rec.Format
	if format == "" {
		format = image.AgentsFormatEROFS
	}
	agentsList := "no agents"
	if len(rec.Agents) > 0 {
		agentsList = strings.Join(rec.Agents, ", ")
	}
	return []Check{{
		ID:     "agents-disk",
		Name:   "agents disk",
		OK:     true,
		Detail: fmt.Sprintf("%s (%s, %s)", shortAgentsDigest(rec.Digest), format, agentsList),
	}}
}

func shortAgentsDigest(d string) string {
	h := strings.TrimPrefix(strings.TrimSpace(d), "sha256:")
	if len(h) > 12 {
		return "sha256:" + h[:12]
	}
	return d
}
