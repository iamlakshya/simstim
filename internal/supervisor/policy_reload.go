package supervisor

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
)

// handlePolicyReload validates and reloads raw egress PolicyTOML under
// s.policyMu, keeping layered manifests' Layers and Policy synchronized so
// policy.ls, policy.check, and subsequent wakes preserve the reloaded policy.
func (s *Supervisor) handlePolicyReload(w *proto.Writer, req proto.Request) {
	if s.egress == nil {
		writeResponseError(w, req.ID, "no_egress", "this session has no egress process", "Start a walled session with network egress enabled.")
		return
	}
	var args egress.ReloadArgs
	if err := json.Unmarshal(req.Args, &args); err != nil {
		writeResponseError(w, req.ID, "bad_request", "invalid policy reload request", "Pass valid policy_toml JSON.")
		return
	}
	cfg, err := egress.ParsePolicy([]byte(args.PolicyTOML))
	if err != nil {
		writeResponseError(w, req.ID, "bad_policy", err.Error(), "Fix the session policy TOML.")
		return
	}

	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	s.mu.Lock()
	cp := snapshotManifest(s.m)
	s.mu.Unlock()

	hasLayers := len(cp.Layers) > 0
	reloadTOML := args.PolicyTOML
	if hasLayers {
		_, tomlDoc, merr := host.ReplaceConfigLayersInManifest(&cp, api.PolicyReplaceArgs{
			Layers: []api.Layer{layerFromEgressConfig(cfg)},
		})
		if merr != nil {
			failPolicyError(w, req.ID, merr)
			return
		}
		reloadTOML = tomlDoc
	} else {
		applyUnlayeredPolicyReload(&cp, args.PolicyTOML, cfg)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	err = s.egress.Reload(ctx, reloadTOML)
	if err == nil && hasLayers && !grant.HasLockdownLayer(cp.Layers) {
		replayTimedSessionGrants(ctx, s.egress, cp.Layers)
	}
	cancel()
	if err != nil {
		writeResponseError(w, req.ID, "bad_policy", err.Error(), "Check the session policy fields.")
		return
	}

	newBudget := cfg.Network.ModelBudget
	if cp.Wall != nil {
		newBudget = cp.Wall.ModelBudget
	}
	s.mu.Lock()
	if hasLayers {
		s.m.Layers = cp.Layers
		s.m.Policy = cp.Policy
	}
	if cp.Wall != nil {
		s.m.Wall = cp.Wall
	}
	s.updateReloadedUsageLocked(newBudget)
	s.mu.Unlock()

	_ = s.save(false)
	if hasLayers {
		s.syncPolicyPorts(&cp, true)
	}
	s.audit.Record(AuditEntry{Event: "policy_reload", Session: s.id})
	writeResponse(w, req.ID, nil, nil)
}

func applyUnlayeredPolicyReload(cp *host.Manifest, rawTOML string, cfg egress.Config) {
	if cp.Wall == nil {
		return
	}
	wallCopy := *cp.Wall
	wallCopy.PolicyTOML = rawTOML
	if cfg.Sandbox.Preset != "" {
		wallCopy.Preset = string(cfg.Sandbox.Preset)
	}
	if cfg.Network.Unknown != "" {
		wallCopy.Unknown = string(cfg.Network.Unknown)
	}
	if cfg.Network.LAN != nil {
		v := *cfg.Network.LAN
		wallCopy.NetworkLAN = &v
	}
	if cfg.Network.MinReleaseAge != "" {
		wallCopy.MinReleaseAge = cfg.Network.MinReleaseAge
	}
	if cfg.Network.Hold != "" {
		wallCopy.Hold = cfg.Network.Hold
	}
	if cfg.Network.AskOpen != "" {
		wallCopy.AskOpen = cfg.Network.AskOpen
	}
	wallCopy.ModelBudget = cfg.Network.ModelBudget
	wallCopy.UploadBudget = cfg.Network.UploadBudget
	cp.Wall = &wallCopy
}

func (s *Supervisor) updateReloadedUsageLocked(newBudget int64) {
	if newBudget <= 0 && s.m.Usage == nil {
		return
	}
	next := s.m.Usage.Clone()
	if next == nil {
		next = &api.SessionUsage{}
	}
	next.Budget = newBudget
	s.m.Usage = next
	if newBudget == 0 || next.Total.TotalTokens < newBudget {
		s.budgetAlerted = false
		s.budgetAlertLimit = 0
	}
}

func layerFromEgressConfig(cfg egress.Config) api.Layer {
	l := api.Layer{Kind: api.LayerAll}
	if cfg.Sandbox.Preset != "" || cfg.Sandbox.PackageManagers != "" {
		l.Sandbox = &api.LayerSandbox{
			Preset:          string(cfg.Sandbox.Preset),
			PackageManagers: cfg.Sandbox.PackageManagers,
		}
	}
	netCfg := &api.LayerNetwork{
		Allow:         slices.Clone(cfg.Network.Allow),
		Deny:          slices.Clone(cfg.Network.Deny),
		Push:          slices.Clone(cfg.Network.Push),
		Unknown:       string(cfg.Network.Unknown),
		LAN:           cfg.Network.LAN,
		Hold:          cfg.Network.Hold,
		AskOpen:       cfg.Network.AskOpen,
		UploadBudget:  cfg.Network.UploadBudget,
		MinReleaseAge: cfg.Network.MinReleaseAge,
	}
	if cfg.Network.ModelBudget > 0 {
		mb := cfg.Network.ModelBudget
		netCfg.ModelBudget = &mb
	}
	if len(cfg.Network.ModelTools) > 0 {
		netCfg.ModelTools = make(map[string][]string, len(cfg.Network.ModelTools))
		for k, v := range cfg.Network.ModelTools {
			netCfg.ModelTools[k] = slices.Clone(v)
		}
	}
	l.Network = netCfg
	if c := cfg.Classifier; c.Judge != "" || c.Endpoint != "" || c.Model != "" || c.Key != "" ||
		c.Command != "" || c.Unsure != "" || c.MaxScope != "" || c.Timeout != "" ||
		c.Rate != 0 || c.RDAP != nil || c.Popularity != "" {
		lc := &api.LayerClassifier{
			Judge:      c.Judge,
			Endpoint:   c.Endpoint,
			Model:      c.Model,
			Key:        c.Key,
			Command:    c.Command,
			Unsure:     c.Unsure,
			MaxScope:   c.MaxScope,
			Timeout:    c.Timeout,
			RDAP:       c.RDAP,
			Popularity: c.Popularity,
		}
		if c.Rate != 0 {
			r := c.Rate
			lc.Rate = &r
		}
		l.Classifier = lc
	}
	lockDeny := make([]string, 0, len(cfg.Lock.Deny)+len(cfg.Lock.Network.Deny))
	lockDeny = append(lockDeny, cfg.Lock.Deny...)
	lockDeny = append(lockDeny, cfg.Lock.Network.Deny...)
	if len(lockDeny) > 0 {
		l.Lock = &api.Lock{Deny: lockDeny}
	}
	return l
}
