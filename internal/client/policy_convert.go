package client

import (
	"maps"
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
)

func hostSandboxToAPI(sb *HostSandbox) *api.LayerSandbox {
	if sb == nil {
		return nil
	}
	out := &api.LayerSandbox{
		Wall:            sb.Wall,
		Preset:          sb.Preset,
		Profile:         sb.Profile,
		System:          sb.System,
		Image:           sb.Image,
		DiskMax:         sb.DiskMax,
		Checkpoints:     cloneIntPtr(sb.Checkpoints),
		IdleStop:        sb.IdleStop,
		IdleKeepMemory:  cloneBoolPtrVal(sb.IdleKeepMemory),
		Paste:           sb.Paste,
		PullMax:         sb.PullMax,
		CPMax:           sb.CPMax,
		Docker:          sb.Docker,
		Sudo:            sb.Sudo,
		Push:            sb.Push,
		PackageManagers: sb.PackageManagers,
		Shell:           sb.Shell,
		Memory:          sb.Memory,
		CopyMax:         sb.CopyMax,
		SeedMax:         sb.SeedMax,
		KeepCaches:      sb.KeepCaches,
		Decoys:          cloneBoolPtr(sb.Decoys),
		MaxRun:          sb.MaxRun,
		Host:            HostRuleStrings(sb.Host),
		Mounts:          slices.Clone(sb.Mounts),
		Secrets:         slices.Clone(sb.Secrets),
		SSHKeys:         slices.Clone(sb.SSHKeys),
		Include:         slices.Clone(sb.Include),
		Keep:            slices.Clone(sb.Keep),
		CopyIn:          slices.Clone(sb.CopyIn),
		Caches:          slices.Clone(sb.Caches),
		Env:             maps.Clone(sb.Env),
	}
	if sb.CPUs > 0 {
		n := sb.CPUs
		out.CPUs = &n
	}
	return out
}

func policySandboxToAPI(sb *PolicySandbox) *api.LayerSandbox {
	if sb == nil {
		return nil
	}
	out := &api.LayerSandbox{
		Wall:            sb.Wall,
		Preset:          sb.Preset,
		Profile:         sb.Profile,
		System:          sb.System,
		Image:           sb.Image,
		DiskMax:         sb.DiskMax,
		Checkpoints:     cloneIntPtr(sb.Checkpoints),
		IdleStop:        sb.IdleStop,
		IdleKeepMemory:  cloneBoolPtrVal(sb.IdleKeepMemory),
		Paste:           sb.Paste,
		PullMax:         sb.PullMax,
		CPMax:           sb.CPMax,
		PackageManagers: sb.PackageManagers,
		Shell:           sb.Shell,
		Memory:          sb.Memory,
		CopyMax:         sb.CopyMax,
		SeedMax:         sb.SeedMax,
		KeepCaches:      sb.KeepCaches,
		Decoys:          cloneBoolPtr(sb.Decoys),
		MaxRun:          sb.MaxRun,
		Host:            HostRuleStrings(sb.Host),
		Mounts:          slices.Clone(sb.Mounts),
		Secrets:         slices.Clone(sb.Secrets),
		SSHKeys:         slices.Clone(sb.SSHKeys),
		Include:         slices.Clone(sb.Include),
		Keep:            slices.Clone(sb.Keep),
		CopyIn:          slices.Clone(sb.CopyIn),
		Caches:          slices.Clone(sb.Caches),
		Env:             maps.Clone(sb.Env),
	}
	if sb.CPUs > 0 {
		n := sb.CPUs
		out.CPUs = &n
	}
	if sb.Docker {
		out.Docker = boolPtr(true)
	}
	if sb.Sudo {
		out.Sudo = boolPtr(true)
	}
	if sb.Push {
		out.Push = boolPtr(true)
	}
	return out
}

func policyNetworkToAPI(nw *PolicyNetwork) *api.LayerNetwork {
	if nw == nil {
		return nil
	}
	out := &api.LayerNetwork{
		Allow:         slices.Clone(nw.Allow),
		Deny:          slices.Clone(nw.Deny),
		Push:          slices.Clone(nw.Push),
		Unknown:       nw.Unknown,
		LAN:           nw.LAN,
		Hold:          nw.Hold,
		AskOpen:       nw.AskOpen,
		UploadBudget:  nw.UploadBudget,
		MinReleaseAge: nw.MinReleaseAge,
	}
	if nw.ModelBudget > 0 {
		v := nw.ModelBudget
		out.ModelBudget = &v
	}
	if len(nw.ModelTools) > 0 {
		out.ModelTools = make(map[string][]string, len(nw.ModelTools))
		for k, v := range nw.ModelTools {
			out.ModelTools[k] = slices.Clone(v)
		}
	}
	return out
}

func classifierToAPI(cl *ClassifierSettings) *api.LayerClassifier {
	if cl == nil {
		return nil
	}
	return &api.LayerClassifier{
		Judge:      cl.Judge,
		Endpoint:   cl.Endpoint,
		Model:      cl.Model,
		Key:        cl.Key,
		Command:    cl.Command,
		Unsure:     cl.Unsure,
		MaxScope:   cl.MaxScope,
		Timeout:    cl.Timeout,
		Rate:       cl.Rate,
		RDAP:       cl.RDAP,
		Popularity: cl.Popularity,
	}
}

func lockToAPI(lk *LockSettings) *api.Lock {
	if lk == nil {
		return nil
	}
	out := &api.Lock{
		Deny:       slices.Clone(lk.Deny),
		Classifier: classifierToAPI(lk.Classifier),
	}
	if lk.Sandbox != nil {
		out.Sandbox = &api.LayerSandbox{
			Wall:            lk.Sandbox.Wall,
			Preset:          lk.Sandbox.Preset,
			System:          lk.Sandbox.System,
			Paste:           lk.Sandbox.Paste,
			PackageManagers: lk.Sandbox.PackageManagers,
			Sudo:            lk.Sandbox.Sudo,
			Docker:          lk.Sandbox.Docker,
			Push:            lk.Sandbox.Push,
			Checkpoints:     cloneIntPtr(lk.Sandbox.Checkpoints),
			Decoys:          cloneBoolPtr(lk.Sandbox.Decoys),
		}
	}
	if lk.Network != nil {
		out.Network = &api.LayerNetwork{
			Deny:          slices.Clone(lk.Network.Deny),
			Unknown:       lk.Network.Unknown,
			LAN:           lk.Network.LAN,
			MinReleaseAge: lk.Network.MinReleaseAge,
			UploadBudget:  lk.Network.UploadBudget,
			ModelBudget:   lk.Network.ModelBudget,
		}
	}
	return out
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
