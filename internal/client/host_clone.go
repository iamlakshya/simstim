package client

import (
	"maps"
	"slices"
)

// Clone returns a deep copy of h so callers can snapshot and mutate host
// settings without aliasing nested pointers, slices or maps.
func (h Host) Clone() Host {
	cp := h
	if h.Labels != nil {
		cp.Labels = maps.Clone(h.Labels)
	}
	if h.Secrets != nil {
		cp.Secrets = slices.Clone(h.Secrets)
	}
	if h.Provider != nil {
		p := *h.Provider
		cp.Provider = &p
	}
	if h.Machine != nil {
		m := *h.Machine
		cp.Machine = &m
	}
	if h.Sandbox != nil {
		cp.Sandbox = cloneHostSandbox(h.Sandbox)
	}
	if h.Network != nil {
		cp.Network = clonePolicyNetwork(h.Network)
	}
	if h.Classifier != nil {
		cp.Classifier = cloneClassifierSettings(h.Classifier)
	}
	if h.Lock != nil {
		cp.Lock = cloneLockSettings(h.Lock)
	}
	if h.Prepared != nil {
		pr := *h.Prepared
		cp.Prepared = &pr
	}
	if h.Place != nil {
		pl := *h.Place
		pl.Pool = clonePtr(h.Place.Pool)
		pl.Features = slices.Clone(h.Place.Features)
		pl.Mandatory = slices.Clone(h.Place.Mandatory)
		cp.Place = &pl
	}
	return cp
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneAnySlice(v any) any {
	switch s := v.(type) {
	case []string:
		return slices.Clone(s)
	case []any:
		return slices.Clone(s)
	default:
		return v
	}
}

func cloneHostSandbox(src *HostSandbox) *HostSandbox {
	cp := *src
	cp.Checkpoints = clonePtr(src.Checkpoints)
	cp.IdleKeepMemory = clonePtr(src.IdleKeepMemory)
	cp.Env = maps.Clone(src.Env)
	cp.CopyIn = slices.Clone(src.CopyIn)
	cp.KeepCaches = clonePtr(src.KeepCaches)
	cp.Decoys = clonePtr(src.Decoys)
	cp.Caches = slices.Clone(src.Caches)
	cp.Sudo = clonePtr(src.Sudo)
	cp.Docker = clonePtr(src.Docker)
	cp.Push = clonePtr(src.Push)
	cp.Keep = slices.Clone(src.Keep)
	cp.SSHKeys = slices.Clone(src.SSHKeys)
	cp.Mounts = slices.Clone(src.Mounts)
	cp.Secrets = slices.Clone(src.Secrets)
	cp.Include = slices.Clone(src.Include)
	cp.Host = cloneAnySlice(src.Host)
	return &cp
}

func cloneClassifierSettings(src *ClassifierSettings) *ClassifierSettings {
	cp := *src
	cp.Rate = clonePtr(src.Rate)
	cp.RDAP = clonePtr(src.RDAP)
	return &cp
}

func cloneLockSettings(src *LockSettings) *LockSettings {
	cp := *src
	cp.Deny = slices.Clone(src.Deny)
	if src.Sandbox != nil {
		sb := *src.Sandbox
		sb.Sudo = clonePtr(src.Sandbox.Sudo)
		sb.Docker = clonePtr(src.Sandbox.Docker)
		sb.Push = clonePtr(src.Sandbox.Push)
		sb.Checkpoints = clonePtr(src.Sandbox.Checkpoints)
		sb.Decoys = clonePtr(src.Sandbox.Decoys)
		sb.Host = cloneAnySlice(src.Sandbox.Host)
		cp.Sandbox = &sb
	}
	if src.Network != nil {
		nw := *src.Network
		nw.Deny = slices.Clone(src.Network.Deny)
		nw.LAN = clonePtr(src.Network.LAN)
		nw.ModelBudget = clonePtr(src.Network.ModelBudget)
		cp.Network = &nw
	}
	if src.Classifier != nil {
		cp.Classifier = cloneClassifierSettings(src.Classifier)
	}
	return &cp
}
