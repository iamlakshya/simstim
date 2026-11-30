package cli

import (
	"slices"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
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

func mapHost(h client.Host) schema.Host                       { return engine.MapHost(h) }
func mapHostProvider(p *client.Provider) *schema.HostProvider { return engine.MapHostProvider(p) }
func mapHostMachine(m *client.Machine) *schema.HostMachine    { return engine.MapHostMachine(m) }
func mapHostPrepared(p *client.HostPrepared) *schema.HostPrepared {
	return engine.MapHostPrepared(p)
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
