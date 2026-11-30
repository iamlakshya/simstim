package cli

import (
	"slices"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

// legacyHostMachine preserves the deprecated Go-case Machine keys emitted by
// `host ls --json` until v0.4.0 and 11 November 2027 without reflection.
type legacyHostMachine struct {
	Provider     string
	ID           string
	User         string
	Image        string
	Template     string
	IdleStop     string
	BusyLease    string
	TokenCommand string
	Stdin        string
}

// legacyHostProvider preserves the deprecated Go-case Provider keys emitted by
// `host ls --json` until v0.4.0 and 11 November 2027.
type legacyHostProvider struct {
	Script       string
	WakeOnAttach bool
}

// legacyHostListEntry pairs the deprecated Go-case keys with the canonical
// snake_case fields of schema.Host for `host ls --json` without reflection.
type legacyHostListEntry struct {
	V           int                    `json:"v"`
	OldLabels   map[string]string      `json:"Labels"`
	OldMachine  *legacyHostMachine     `json:"Machine"`
	OldName     string                 `json:"Name"`
	OldProvider *legacyHostProvider    `json:"Provider"`
	OldSSH      string                 `json:"SSH"`
	OldSSHConf  string                 `json:"SSHConfig"`
	OldSecrets  []string               `json:"Secrets"`
	Classifier  *schema.HostClassifier `json:"classifier,omitempty"`
	Labels      map[string]string      `json:"labels,omitempty"`
	Lock        *schema.HostLock       `json:"lock,omitempty"`
	Machine     *schema.HostMachine    `json:"machine,omitempty"`
	Name        string                 `json:"name,omitempty"`
	Network     *schema.HostNetwork    `json:"network,omitempty"`
	Place       *schema.HostPlace      `json:"place,omitempty"`
	Prepared    *schema.HostPrepared   `json:"prepared,omitempty"`
	Provider    *schema.HostProvider   `json:"provider,omitempty"`
	Repos       string                 `json:"repos,omitempty"`
	Sandbox     *schema.HostSandbox    `json:"sandbox,omitempty"`
	Secrets     []string               `json:"secrets,omitempty"`
	SSH         string                 `json:"ssh,omitempty"`
	SSHConfig   string                 `json:"ssh_config,omitempty"`
	Trusted     bool                   `json:"trusted,omitempty"`
	WallFloor   string                 `json:"wall_floor,omitempty"`
}

func hostObject(h client.Host) legacyHostListEntry {
	canon := mapHost(h)
	out := legacyHostListEntry{
		V:          schema.Version,
		OldLabels:  cloneStringMap(h.Labels),
		OldName:    h.Name,
		OldSSH:     h.SSH,
		OldSSHConf: h.SSHConfig,
		OldSecrets: slices.Clone(h.Secrets),
		Classifier: canon.Classifier,
		Labels:     canon.Labels,
		Lock:       canon.Lock,
		Machine:    canon.Machine,
		Name:       canon.Name,
		Network:    canon.Network,
		Place:      canon.Place,
		Prepared:   canon.Prepared,
		Provider:   canon.Provider,
		Repos:      canon.Repos,
		Sandbox:    canon.Sandbox,
		Secrets:    canon.Secrets,
		SSH:        canon.SSH,
		SSHConfig:  canon.SSHConfig,
		Trusted:    canon.Trusted,
		WallFloor:  canon.WallFloor,
	}
	if h.Machine != nil {
		out.OldMachine = &legacyHostMachine{
			Provider:     h.Machine.Provider,
			ID:           h.Machine.ID,
			User:         h.Machine.User,
			Image:        h.Machine.Image,
			Template:     h.Machine.Template,
			IdleStop:     h.Machine.IdleStop,
			BusyLease:    h.Machine.BusyLease,
			TokenCommand: h.Machine.TokenCommand,
			Stdin:        h.Machine.Stdin,
		}
	}
	if h.Provider != nil {
		out.OldProvider = &legacyHostProvider{
			Script:       h.Provider.Script,
			WakeOnAttach: h.Provider.WakeOnAttach,
		}
	}
	return out
}

func mapHost(h client.Host) schema.Host {
	return schema.Host{
		V:          schema.Version,
		Classifier: mapHostClassifier(h.Classifier),
		Labels:     cloneStringMap(h.Labels),
		Lock:       mapHostLock(h.Lock),
		Machine:    mapHostMachine(h.Machine),
		Name:       h.Name,
		Network:    mapHostNetwork(h.Network),
		Place:      mapHostPlace(h.Place),
		Prepared:   mapHostPrepared(h.Prepared),
		Provider:   mapHostProvider(h.Provider),
		Repos:      h.Repos,
		Sandbox:    mapHostSandbox(h.Sandbox),
		Secrets:    slices.Clone(h.Secrets),
		SSH:        h.SSH,
		SSHConfig:  h.SSHConfig,
		Trusted:    h.Trusted,
		WallFloor:  h.WallFloor,
	}
}

func mapHostProvider(p *client.Provider) *schema.HostProvider {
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

func mapHostMachine(m *client.Machine) *schema.HostMachine {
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
	return &schema.HostNetwork{
		Allow:         slices.Clone(n.Allow),
		AskOpen:       n.AskOpen,
		Deny:          slices.Clone(n.Deny),
		Hold:          n.Hold,
		LAN:           cloneBoolPtr(n.LAN),
		MinReleaseAge: n.MinReleaseAge,
		ModelBudget:   n.ModelBudget,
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

func mapHostPrepared(p *client.HostPrepared) *schema.HostPrepared {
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

func mapHostTestResult(r client.LinkReport) schema.HostTestResult {
	return schema.HostTestResult{
		V:           schema.Version,
		ConnectMS:   r.ConnectMS,
		Host:        r.Host,
		RoundTripMS: r.RoundTripMS,
		Path:        mapLinkPath(r.Path),
		Samples:     mapLinkSamples(r.Samples),
		Upload:      mapLinkSpeed(r.Upload),
		Verdict:     mapLinkVerdict(r.Verdict),
	}
}

func mapLinkPath(p *client.LinkPath) *schema.LinkPath {
	if p == nil {
		return nil
	}
	out := &schema.LinkPath{
		Kind:      p.Kind,
		Summary:   p.Summary,
		Hostname:  p.Hostname,
		ProxyJump: slices.Clone(p.ProxyJump),
		ProxyTool: p.ProxyTool,
		ProxyBin:  p.ProxyBin,
	}
	if p.Tailscale != nil {
		out.Tailscale = &schema.TailscalePath{
			Mode:  p.Tailscale.Mode,
			Relay: p.Tailscale.Relay,
			Peer:  p.Tailscale.Peer,
		}
	}
	return out
}

func mapLinkSamples(s *client.LinkSamples) *schema.LinkSamples {
	if s == nil {
		return nil
	}
	return &schema.LinkSamples{
		Sent:     s.Sent,
		Received: s.Received,
		Lost:     s.Lost,
		LossPct:  s.LossPct,
		MinMS:    s.MinMS,
		MedianMS: s.MedianMS,
		P95MS:    s.P95MS,
		MaxMS:    s.MaxMS,
		JitterMS: s.JitterMS,
	}
}

func mapLinkSpeed(u *client.LinkSpeed) *schema.LinkSpeed {
	if u == nil {
		return nil
	}
	return &schema.LinkSpeed{
		Bytes:      u.Bytes,
		DurationMS: u.DurationMS,
		Mbps:       u.Mbps,
		MiBPerSec:  u.MiBPerSec,
	}
}

func mapLinkVerdict(v client.LinkVerdict) *schema.LinkVerdict {
	if v.Status == "" && v.Summary == "" && v.Try == "" {
		return nil
	}
	return &schema.LinkVerdict{
		Status:  v.Status,
		Summary: v.Summary,
		Try:     v.Try,
	}
}
