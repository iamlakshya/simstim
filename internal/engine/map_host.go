package engine

import (
	"slices"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

// MapHost maps a saved host configuration into the canonical snake_case
// schema.Host representation shared across CLI, stdio API and MCP adapters.
func MapHost(h client.Host) schema.Host {
	return schema.Host{
		V:          schema.Version,
		Classifier: mapHostClassifier(h.Classifier),
		Labels:     cloneStringMap(h.Labels),
		Lock:       mapHostLock(h.Lock),
		Machine:    MapHostMachine(h.Machine),
		Name:       h.Name,
		Network:    mapHostNetwork(h.Network),
		Place:      mapHostPlace(h.Place),
		Prepared:   MapHostPrepared(h.Prepared),
		Provider:   MapHostProvider(h.Provider),
		Repos:      h.Repos,
		Sandbox:    mapHostSandbox(h.Sandbox),
		Secrets:    slices.Clone(h.Secrets),
		SSH:        h.SSH,
		SSHConfig:  h.SSHConfig,
		Trusted:    h.Trusted,
		WallFloor:  h.WallFloor,
	}
}

// MapHostProvider projects a host's provider script settings into the public schema.
func MapHostProvider(p *client.Provider) *schema.HostProvider {
	if p == nil {
		return nil
	}
	return &schema.HostProvider{Cost: p.Cost, Script: p.Script, WakeOnAttach: p.WakeOnAttach}
}

func mapHostPlace(p *client.HostPlace) *schema.HostPlace {
	if p == nil {
		return nil
	}
	return &schema.HostPlace{
		Cost:         p.Cost,
		Features:     slices.Clone(p.Features),
		Mandatory:    slices.Clone(p.Mandatory),
		MaxSandboxes: p.MaxSandboxes,
		Pool:         cloneBoolPtr(p.Pool),
	}
}

// MapHostMachine projects a created host's machine metadata into the public schema.
func MapHostMachine(m *client.Machine) *schema.HostMachine {
	if m == nil {
		return nil
	}
	return &schema.HostMachine{
		Autostart:    m.Autostart,
		BusyLease:    m.BusyLease,
		Created:      m.Created,
		ID:           m.ID,
		IdleStop:     m.IdleStop,
		Image:        m.Image,
		Provider:     m.Provider,
		Session:      m.Session,
		SessionID:    m.SessionID,
		Stdin:        m.Stdin,
		Template:     m.Template,
		TokenCommand: m.TokenCommand,
		User:         m.User,
	}
}

func mapHostSandbox(s *client.HostSandbox) *schema.HostSandbox {
	if s == nil {
		return nil
	}
	return &schema.HostSandbox{
		Caches:          slices.Clone(s.Caches),
		Checkpoints:     cloneIntPtr(s.Checkpoints),
		CopyIn:          slices.Clone(s.CopyIn),
		CopyMax:         s.CopyMax,
		CPMax:           s.CPMax,
		CPUs:            s.CPUs,
		Decoys:          cloneBoolPtr(s.Decoys),
		DiskMax:         s.DiskMax,
		Docker:          cloneBoolPtr(s.Docker),
		Env:             cloneStringMap(s.Env),
		Host:            client.HostRuleStrings(s.Host),
		IdleKeepMemory:  cloneBoolPtr(s.IdleKeepMemory),
		IdleStop:        s.IdleStop,
		Image:           s.Image,
		Include:         slices.Clone(s.Include),
		Keep:            slices.Clone(s.Keep),
		KeepCaches:      cloneBoolPtr(s.KeepCaches),
		MaxRun:          s.MaxRun,
		Memory:          s.Memory,
		MirrorPrivate:   s.MirrorPrivate,
		Mounts:          slices.Clone(s.Mounts),
		PackageManagers: s.PackageManagers,
		Paste:           s.Paste,
		Preset:          s.Preset,
		Profile:         s.Profile,
		PullMax:         s.PullMax,
		Push:            cloneBoolPtr(s.Push),
		Secrets:         slices.Clone(s.Secrets),
		SeedMax:         s.SeedMax,
		Shell:           s.Shell,
		SSHKeys:         slices.Clone(s.SSHKeys),
		Sudo:            cloneBoolPtr(s.Sudo),
		System:          s.System,
		Wall:            s.Wall,
	}
}

func mapHostNetwork(n *client.PolicyNetwork) *schema.HostNetwork {
	if n == nil {
		return nil
	}
	var modelBudget int64
	if n.ModelBudget != nil {
		modelBudget = *n.ModelBudget
	}
	return &schema.HostNetwork{
		Allow:         slices.Clone(n.Allow),
		AskOpen:       n.AskOpen,
		Deny:          slices.Clone(n.Deny),
		Hold:          n.Hold,
		LAN:           cloneBoolPtr(n.LAN),
		MinReleaseAge: n.MinReleaseAge,
		ModelBudget:   modelBudget,
		ModelTools:    cloneStringSliceMap(n.ModelTools),
		Push:          slices.Clone(n.Push),
		Unknown:       n.Unknown,
		UploadBudget:  n.UploadBudget,
	}
}

func mapHostClassifier(c *client.ClassifierSettings) *schema.HostClassifier {
	if c == nil {
		return nil
	}
	return &schema.HostClassifier{
		Command:    c.Command,
		Endpoint:   c.Endpoint,
		Judge:      c.Judge,
		Key:        c.Key,
		MaxScope:   c.MaxScope,
		Model:      c.Model,
		Popularity: c.Popularity,
		Rate:       cloneIntPtr(c.Rate),
		RDAP:       cloneBoolPtr(c.RDAP),
		Timeout:    c.Timeout,
		Unsure:     c.Unsure,
	}
}

func mapHostLock(l *client.LockSettings) *schema.HostLock {
	if l == nil {
		return nil
	}
	out := &schema.HostLock{
		Classifier: mapHostClassifier(l.Classifier),
		Deny:       slices.Clone(l.Deny),
	}
	if l.Sandbox != nil {
		out.Sandbox = &schema.HostLockSandbox{
			Checkpoints:     cloneIntPtr(l.Sandbox.Checkpoints),
			Decoys:          cloneBoolPtr(l.Sandbox.Decoys),
			Docker:          cloneBoolPtr(l.Sandbox.Docker),
			PackageManagers: l.Sandbox.PackageManagers,
			Paste:           l.Sandbox.Paste,
			Preset:          l.Sandbox.Preset,
			Push:            cloneBoolPtr(l.Sandbox.Push),
			Sudo:            cloneBoolPtr(l.Sandbox.Sudo),
			System:          l.Sandbox.System,
			Wall:            l.Sandbox.Wall,
		}
	}
	if l.Network != nil {
		out.Network = &schema.HostLockNetwork{
			Deny:          slices.Clone(l.Network.Deny),
			LAN:           cloneBoolPtr(l.Network.LAN),
			MinReleaseAge: l.Network.MinReleaseAge,
			ModelBudget:   cloneInt64Ptr(l.Network.ModelBudget),
			Unknown:       l.Network.Unknown,
			UploadBudget:  l.Network.UploadBudget,
		}
	}
	return out
}

// MapHostPrepared projects a host's sandbox preparation summary into the public schema.
func MapHostPrepared(p *client.HostPrepared) *schema.HostPrepared {
	if p == nil {
		return nil
	}
	return &schema.HostPrepared{
		Arch:           p.Arch,
		Level:          p.Level,
		LevelAfterRoot: p.LevelAfterRoot,
		MemTotal:       p.MemTotal,
		PreparedAt:     optTime(p.PreparedAt),
		Runtime:        p.Runtime,
	}
}
