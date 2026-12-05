package client

import (
	"maps"
	"reflect"
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
)

// copyLayerFields projects every exported field of T from a config struct
// whose matching fields share the same names and types (such as Settings.Sandbox
// or HostSandbox into PolicySandbox, and Settings.Network into PolicyNetwork).
func copyLayerFields[T any](src any) T {
	sv := reflect.ValueOf(src)
	var out T
	dv := reflect.ValueOf(&out).Elem()
	dt := dv.Type()
	for i := range dt.NumField() {
		name := dt.Field(i).Name
		f := sv.FieldByName(name)
		if !f.IsValid() || !f.Type().AssignableTo(dv.Field(i).Type()) {
			panic("policy conversion missing or mismatched field " + name + " on " + sv.Type().String())
		}
		dv.Field(i).Set(f)
	}
	return out
}

func buildLayerSandbox(in PolicySandbox) *api.LayerSandbox {
	out := &api.LayerSandbox{
		Wall:            in.Wall,
		Preset:          in.Preset,
		Profile:         in.Profile,
		System:          in.System,
		Image:           in.Image,
		DiskMax:         in.DiskMax,
		Checkpoints:     cloneIntPtr(in.Checkpoints),
		IdleStop:        in.IdleStop,
		IdleKeepMemory:  cloneBoolPtr(in.IdleKeepMemory),
		Paste:           in.Paste,
		PullMax:         in.PullMax,
		CPMax:           in.CPMax,
		Docker:          cloneBoolPtr(in.Docker),
		Sudo:            cloneBoolPtr(in.Sudo),
		Push:            cloneBoolPtr(in.Push),
		PackageManagers: in.PackageManagers,
		Shell:           in.Shell,
		Memory:          in.Memory,
		CopyMax:         in.CopyMax,
		SeedMax:         in.SeedMax,
		KeepCaches:      cloneBoolPtr(in.KeepCaches),
		Decoys:          cloneBoolPtr(in.Decoys),
		MaxRun:          in.MaxRun,
		Host:            HostRuleStrings(in.Host),
		Mounts:          slices.Clone(in.Mounts),
		Secrets:         slices.Clone(in.Secrets),
		SSHKeys:         slices.Clone(in.SSHKeys),
		Include:         slices.Clone(in.Include),
		Keep:            slices.Clone(in.Keep),
		CopyIn:          slices.Clone(in.CopyIn),
		Caches:          slices.Clone(in.Caches),
		Env:             maps.Clone(in.Env),
	}
	if in.CPUs > 0 {
		n := in.CPUs
		out.CPUs = &n
	}
	return out
}

func buildLayerNetwork(in PolicyNetwork) *api.LayerNetwork {
	out := &api.LayerNetwork{
		Allow:         slices.Clone(in.Allow),
		Deny:          slices.Clone(in.Deny),
		Push:          slices.Clone(in.Push),
		Unknown:       in.Unknown,
		LAN:           cloneBoolPtr(in.LAN),
		Hold:          in.Hold,
		AskOpen:       in.AskOpen,
		UploadBudget:  in.UploadBudget,
		MinReleaseAge: in.MinReleaseAge,
		ModelBudget:   cloneInt64Ptr(in.ModelBudget),
	}
	if len(in.ModelTools) > 0 {
		out.ModelTools = make(map[string][]string, len(in.ModelTools))
		for k, v := range in.ModelTools {
			out.ModelTools[k] = slices.Clone(v)
		}
	}
	return out
}

func hostSandboxToAPI(sb *HostSandbox) *api.LayerSandbox {
	if sb == nil {
		return nil
	}
	return buildLayerSandbox(copyLayerFields[PolicySandbox](*sb))
}

func policySandboxToAPI(sb *PolicySandbox) *api.LayerSandbox {
	if sb == nil {
		return nil
	}
	return buildLayerSandbox(*sb)
}

func settingsSandboxToAPI(s Settings) *api.LayerSandbox {
	return buildLayerSandbox(copyLayerFields[PolicySandbox](s.Sandbox))
}

func policyNetworkToAPI(nw *PolicyNetwork) *api.LayerNetwork {
	if nw == nil {
		return nil
	}
	return buildLayerNetwork(*nw)
}

func settingsNetworkToAPI(s Settings) *api.LayerNetwork {
	return buildLayerNetwork(copyLayerFields[PolicyNetwork](s.Network))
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
			Sudo:            cloneBoolPtr(lk.Sandbox.Sudo),
			Docker:          cloneBoolPtr(lk.Sandbox.Docker),
			Push:            cloneBoolPtr(lk.Sandbox.Push),
			Checkpoints:     cloneIntPtr(lk.Sandbox.Checkpoints),
			Decoys:          cloneBoolPtr(lk.Sandbox.Decoys),
		}
	}
	if lk.Network != nil {
		out.Network = &api.LayerNetwork{
			Deny:          slices.Clone(lk.Network.Deny),
			Unknown:       lk.Network.Unknown,
			LAN:           cloneBoolPtr(lk.Network.LAN),
			MinReleaseAge: lk.Network.MinReleaseAge,
			UploadBudget:  lk.Network.UploadBudget,
			ModelBudget:   cloneInt64Ptr(lk.Network.ModelBudget),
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

func cloneInt64Ptr(p *int64) *int64 {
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
