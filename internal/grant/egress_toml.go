package grant

import (
	"fmt"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
)

type egressTOMLDoc struct {
	Session    string                `toml:"session,omitempty"`
	Agent      string                `toml:"agent,omitempty"`
	Sandbox    egressTOMLSandbox     `toml:"sandbox"`
	Network    egressTOMLNetwork     `toml:"network"`
	Classifier *egressTOMLClassifier `toml:"classifier,omitempty"`
	Lock       *egressTOMLLock       `toml:"lock,omitempty"`
}

type egressTOMLSandbox struct {
	Preset          string `toml:"preset"`
	PackageManagers string `toml:"package_managers,omitempty"`
}

type egressTOMLNetwork struct {
	Allow         []string            `toml:"allow,omitempty"`
	Deny          []string            `toml:"deny,omitempty"`
	Push          []string            `toml:"push,omitempty"`
	LAN           *bool               `toml:"lan,omitempty"`
	Unknown       string              `toml:"unknown"`
	Hold          string              `toml:"hold,omitempty"`
	AskOpen       string              `toml:"ask_open,omitempty"`
	MinReleaseAge string              `toml:"min_release_age,omitempty"`
	ModelBudget   int64               `toml:"model_budget,omitempty"`
	UploadBudget  string              `toml:"upload_budget,omitempty"`
	ModelTools    map[string][]string `toml:"model_tools,omitempty"`
}

type egressTOMLClassifier struct {
	Judge      string `toml:"judge,omitempty"`
	Endpoint   string `toml:"endpoint,omitempty"`
	Model      string `toml:"model,omitempty"`
	Key        string `toml:"key,omitempty"`
	Command    string `toml:"command,omitempty"`
	Unsure     string `toml:"unsure,omitempty"`
	MaxScope   string `toml:"max_scope,omitempty"`
	Timeout    string `toml:"timeout,omitempty"`
	Rate       int    `toml:"rate,omitempty"`
	RDAP       *bool  `toml:"rdap,omitempty"`
	Popularity string `toml:"popularity,omitempty"`
}

type egressTOMLLock struct {
	Network *egressTOMLLockNetwork `toml:"network,omitempty"`
}

type egressTOMLLockNetwork struct {
	Deny []string `toml:"deny,omitempty"`
}

// BuildEgressTOML serialises a merged Policy into the TOML document consumed by
// internal/egress.ParsePolicy.
func BuildEgressTOML(p *api.Policy, session, agent string) string {
	doc := buildEgressDoc(p, session, agent)
	b, err := toml.Marshal(doc)
	if err != nil {
		panic(fmt.Sprintf("grant: marshal egress TOML: %v", err))
	}
	return string(b)
}

func buildEgressDoc(p *api.Policy, session, agent string) egressTOMLDoc {
	preset := p.Sandbox.Preset
	if preset == "" {
		preset = api.DefaultSandboxPreset
	}
	unknown := p.Network.Unknown
	if unknown == "" {
		unknown = "deny"
	}
	doc := egressTOMLDoc{
		Session: session,
		Agent:   agent,
		Sandbox: egressTOMLSandbox{
			Preset:          preset,
			PackageManagers: p.Sandbox.PackageManagers,
		},
		Network: egressTOMLNetwork{
			Allow:         p.Network.Allow,
			Deny:          p.Network.Deny,
			Push:          p.Network.Push,
			LAN:           p.Network.LAN,
			Unknown:       unknown,
			Hold:          p.Network.Hold,
			AskOpen:       p.Network.AskOpen,
			MinReleaseAge: p.Network.MinReleaseAge,
			UploadBudget:  p.Network.UploadBudget,
			ModelTools:    p.Network.ModelTools,
		},
	}
	if p.Network.ModelBudget != nil && *p.Network.ModelBudget > 0 {
		doc.Network.ModelBudget = *p.Network.ModelBudget
	}
	if cl := buildEgressTOMLClassifier(p.Classifier, unknown == "classify"); cl != nil {
		doc.Classifier = cl
	}
	if len(p.Locks) > 0 {
		lockDenies := make([]string, 0, len(p.Locks))
		for _, lr := range p.Locks {
			if lr.Door == string(api.DoorNet) && lr.Action == "deny" {
				lockDenies = append(lockDenies, lr.Target)
			}
		}
		if len(lockDenies) > 0 {
			doc.Lock = &egressTOMLLock{
				Network: &egressTOMLLockNetwork{Deny: lockDenies},
			}
		}
	}
	return doc
}

func egressLockNetworkDeny(lock *egressTOMLLock) []string {
	if lock == nil || lock.Network == nil {
		return nil
	}
	return lock.Network.Deny
}

func egressClassifierOrZero(cl *egressTOMLClassifier) egressTOMLClassifier {
	if cl == nil {
		return egressTOMLClassifier{}
	}
	return *cl
}

func buildEgressTOMLClassifier(c api.LayerClassifier, force bool) *egressTOMLClassifier {
	hasAny := c.Judge != "" || c.Endpoint != "" || c.Model != "" || c.Key != "" ||
		c.Command != "" || c.Unsure != "" || c.MaxScope != "" || c.Timeout != "" ||
		(c.Rate != nil && *c.Rate > 0) || c.RDAP != nil || c.Popularity != ""
	if !hasAny && !force {
		return nil
	}
	cl := &egressTOMLClassifier{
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
	if c.Rate != nil && *c.Rate > 0 {
		cl.Rate = *c.Rate
	}
	return cl
}
