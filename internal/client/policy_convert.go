package client

import (
	"maps"
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
)

type sandboxLayerInput struct {
	Wall            string
	Preset          string
	Profile         string
	System          string
	Image           string
	DiskMax         string
	Checkpoints     *int
	IdleStop        string
	IdleKeepMemory  *bool
	Paste           string
	PullMax         string
	CPMax           string
	CPUs            int
	Docker          *bool
	Sudo            *bool
	Push            *bool
	PackageManagers string
	Shell           string
	Memory          string
	CopyMax         string
	SeedMax         string
	KeepCaches      *bool
	Decoys          *bool
	MaxRun          string
	Host            any
	Mounts          []string
	Secrets         []string
	SSHKeys         []string
	Include         []string
	Keep            []string
	CopyIn          []string
	Caches          []string
	Env             map[string]string
}

type networkLayerInput struct {
	Allow         []string
	Deny          []string
	Push          []string
	Unknown       string
	LAN           *bool
	Hold          string
	AskOpen       string
	UploadBudget  string
	MinReleaseAge string
	ModelBudget   int64
	ModelTools    map[string][]string
}

func buildLayerSandbox(in sandboxLayerInput) *api.LayerSandbox {
	out := &api.LayerSandbox{
		Wall:            in.Wall,
		Preset:          in.Preset,
		Profile:         in.Profile,
		System:          in.System,
		Image:           in.Image,
		DiskMax:         in.DiskMax,
		Checkpoints:     cloneIntPtr(in.Checkpoints),
		IdleStop:        in.IdleStop,
		IdleKeepMemory:  cloneBoolPtrVal(in.IdleKeepMemory),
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

func buildLayerNetwork(in networkLayerInput) *api.LayerNetwork {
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
	}
	if in.ModelBudget > 0 {
		v := in.ModelBudget
		out.ModelBudget = &v
	}
	if len(in.ModelTools) > 0 {
		out.ModelTools = make(map[string][]string, len(in.ModelTools))
		for k, v := range in.ModelTools {
			out.ModelTools[k] = slices.Clone(v)
		}
	}
	return out
}

func trueBoolPtr(v bool) *bool {
	if !v {
		return nil
	}
	return boolPtr(true)
}

func hostSandboxToAPI(sb *HostSandbox) *api.LayerSandbox {
	if sb == nil {
		return nil
	}
	return buildLayerSandbox(sandboxLayerInput{
		Wall:            sb.Wall,
		Preset:          sb.Preset,
		Profile:         sb.Profile,
		System:          sb.System,
		Image:           sb.Image,
		DiskMax:         sb.DiskMax,
		Checkpoints:     sb.Checkpoints,
		IdleStop:        sb.IdleStop,
		IdleKeepMemory:  sb.IdleKeepMemory,
		Paste:           sb.Paste,
		PullMax:         sb.PullMax,
		CPMax:           sb.CPMax,
		CPUs:            sb.CPUs,
		Docker:          sb.Docker,
		Sudo:            sb.Sudo,
		Push:            sb.Push,
		PackageManagers: sb.PackageManagers,
		Shell:           sb.Shell,
		Memory:          sb.Memory,
		CopyMax:         sb.CopyMax,
		SeedMax:         sb.SeedMax,
		KeepCaches:      sb.KeepCaches,
		Decoys:          sb.Decoys,
		MaxRun:          sb.MaxRun,
		Host:            sb.Host,
		Mounts:          sb.Mounts,
		Secrets:         sb.Secrets,
		SSHKeys:         sb.SSHKeys,
		Include:         sb.Include,
		Keep:            sb.Keep,
		CopyIn:          sb.CopyIn,
		Caches:          sb.Caches,
		Env:             sb.Env,
	})
}

func policySandboxToAPI(sb *PolicySandbox) *api.LayerSandbox {
	if sb == nil {
		return nil
	}
	return buildLayerSandbox(sandboxLayerInput{
		Wall:            sb.Wall,
		Preset:          sb.Preset,
		Profile:         sb.Profile,
		System:          sb.System,
		Image:           sb.Image,
		DiskMax:         sb.DiskMax,
		Checkpoints:     sb.Checkpoints,
		IdleStop:        sb.IdleStop,
		IdleKeepMemory:  sb.IdleKeepMemory,
		Paste:           sb.Paste,
		PullMax:         sb.PullMax,
		CPMax:           sb.CPMax,
		CPUs:            sb.CPUs,
		Docker:          trueBoolPtr(sb.Docker),
		Sudo:            trueBoolPtr(sb.Sudo),
		Push:            trueBoolPtr(sb.Push),
		PackageManagers: sb.PackageManagers,
		Shell:           sb.Shell,
		Memory:          sb.Memory,
		CopyMax:         sb.CopyMax,
		SeedMax:         sb.SeedMax,
		KeepCaches:      sb.KeepCaches,
		Decoys:          sb.Decoys,
		MaxRun:          sb.MaxRun,
		Host:            sb.Host,
		Mounts:          sb.Mounts,
		Secrets:         sb.Secrets,
		SSHKeys:         sb.SSHKeys,
		Include:         sb.Include,
		Keep:            sb.Keep,
		CopyIn:          sb.CopyIn,
		Caches:          sb.Caches,
		Env:             sb.Env,
	})
}

func settingsSandboxToAPI(s Settings) *api.LayerSandbox {
	sb := s.Sandbox
	return buildLayerSandbox(sandboxLayerInput{
		Wall:            sb.Wall,
		Preset:          sb.Preset,
		Profile:         sb.Profile,
		System:          sb.System,
		Image:           sb.Image,
		DiskMax:         sb.DiskMax,
		Checkpoints:     sb.Checkpoints,
		IdleStop:        sb.IdleStop,
		IdleKeepMemory:  sb.IdleKeepMemory,
		Paste:           sb.Paste,
		PullMax:         sb.PullMax,
		CPMax:           sb.CPMax,
		CPUs:            sb.CPUs,
		Docker:          trueBoolPtr(sb.Docker),
		Sudo:            trueBoolPtr(sb.Sudo),
		Push:            trueBoolPtr(sb.Push),
		PackageManagers: sb.PackageManagers,
		Shell:           sb.Shell,
		Memory:          sb.Memory,
		CopyMax:         sb.CopyMax,
		SeedMax:         sb.SeedMax,
		KeepCaches:      sb.KeepCaches,
		Decoys:          sb.Decoys,
		MaxRun:          sb.MaxRun,
		Host:            sb.Host,
		Mounts:          sb.Mounts,
		Secrets:         sb.Secrets,
		SSHKeys:         sb.SSHKeys,
		Include:         sb.Include,
		Keep:            sb.Keep,
		CopyIn:          sb.CopyIn,
		Caches:          sb.Caches,
		Env:             sb.Env,
	})
}

func policyNetworkToAPI(nw *PolicyNetwork) *api.LayerNetwork {
	if nw == nil {
		return nil
	}
	return buildLayerNetwork(networkLayerInput{
		Allow:         nw.Allow,
		Deny:          nw.Deny,
		Push:          nw.Push,
		Unknown:       nw.Unknown,
		LAN:           nw.LAN,
		Hold:          nw.Hold,
		AskOpen:       nw.AskOpen,
		UploadBudget:  nw.UploadBudget,
		MinReleaseAge: nw.MinReleaseAge,
		ModelBudget:   nw.ModelBudget,
		ModelTools:    nw.ModelTools,
	})
}

func settingsNetworkToAPI(s Settings) *api.LayerNetwork {
	nw := s.Network
	return buildLayerNetwork(networkLayerInput{
		Allow:         nw.Allow,
		Deny:          nw.Deny,
		Push:          nw.Push,
		Unknown:       nw.Unknown,
		LAN:           nw.LAN,
		Hold:          nw.Hold,
		AskOpen:       nw.AskOpen,
		UploadBudget:  nw.UploadBudget,
		MinReleaseAge: nw.MinReleaseAge,
		ModelBudget:   nw.ModelBudget,
		ModelTools:    nw.ModelTools,
	})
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
