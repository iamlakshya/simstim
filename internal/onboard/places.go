// Package onboard is the guided setup's engine. It knows where agents can
// run on this computer and what each place needs, the walk-through for a
// server the user rents, how to make a host with a provider and clean up
// after a stop, and the agent part of a setup: the checklist, the installs
// and the logins, and what was done.
//
// The setup command (internal/cli) and the launcher (internal/tui) both drive
// it. They hold the screens and the prompts; the decisions live here. The
// design is in docs/contributing/decisions/0020-guided-setup.md.
package onboard

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/provider"
)

// The places agents can run, as Place.Kind names them. Lima, Docker and E2B
// are also the names of their providers.
const (
	SSH    = "ssh"
	Lima   = "lima"
	Docker = "docker"
	E2B    = "e2b"
	Rent   = "rent"
)

// Place is one answer to "where will agents run?".
type Place struct {
	Kind  string
	Title string
	// Ready is true when this computer can use the place now.
	Ready bool
	// Note says what the place gives when it is ready, or what is missing.
	Note string
	// Steps make the place ready, in order. They are empty when it is.
	Steps []Step
	// Hosts are the Host aliases in the user's SSH config, for SSH.
	Hosts []string
}

// Step is one thing for the user to do: words, and maybe a command to run.
type Step struct {
	Say string
	Run string
}

// Probe is what Places reads from this computer. System fills it in from
// the real one; tests fill it in by hand.
type Probe struct {
	// GOOS picks the install steps: "darwin", "linux", or anything else
	// for both.
	GOOS string
	// Has reports whether a program is on PATH.
	Has func(name string) bool
	// SSHHosts are the Host aliases in ~/.ssh/config.
	SSHHosts []string
	// CredentialSource overrides a provider's live credential check when
	// non-nil (used by tests and demos).
	CredentialSource func(provider string) string
	// Providers are the providers this build can make hosts with. Those that
	// implement provider.PlaceProvider appear in the picker.
	Providers []provider.Provider
}

// Places lists where agents can run, in the order the guided setup offers
// them, and says for each whether this computer can use it now, and if not,
// how to make it possible.
func Places(p Probe) []Place {
	has := func(name string) bool { return p.Has != nil && p.Has(name) }
	var out []Place

	ssh := Place{Kind: SSH, Title: "A host in your SSH config", Ready: has("ssh"), Hosts: p.SSHHosts}
	switch {
	case !ssh.Ready:
		ssh.Note = "ssh is not on your PATH"
		ssh.Steps = sshSteps(p.GOOS)
	case len(p.SSHHosts) == 0:
		ssh.Note = "none found; you can type user@host"
	default:
		ssh.Note = fmt.Sprintf("%d found: %s", len(p.SSHHosts), strings.Join(p.SSHHosts, ", "))
	}
	out = append(out, ssh)

	pp := provider.PlaceProbe{
		GOOS:             p.GOOS,
		Has:              has,
		CredentialSource: p.CredentialSource,
	}
	for _, prov := range p.Providers {
		desc, ok := prov.(provider.PlaceProvider)
		if !ok {
			continue
		}
		info := desc.DescribePlace(pp)
		steps := make([]Step, 0, len(info.Steps))
		for _, st := range info.Steps {
			steps = append(steps, Step{Say: st.Say, Run: st.Run})
		}
		out = append(out, Place{
			Kind:  prov.Name(),
			Title: info.Title,
			Ready: info.Ready,
			Note:  info.Note,
			Steps: steps,
		})
	}
	out = append(out, Place{Kind: Rent, Title: "A server I will rent", Ready: true,
		Note: "step by step, with checks"})
	return out
}

// FindPlace returns the place of the given kind.
func FindPlace(places []Place, kind string) (Place, bool) {
	for _, p := range places {
		if p.Kind == kind {
			return p, true
		}
	}
	return Place{}, false
}

func onMac(goos string) bool   { return goos == "darwin" }
func onLinux(goos string) bool { return goos == "linux" }
func either(goos string) bool  { return !onMac(goos) && !onLinux(goos) }

func sshSteps(goos string) []Step {
	var s []Step
	if onLinux(goos) || either(goos) {
		s = append(s, Step{Say: "Install the OpenSSH client from your distribution's packages, for example:", Run: "sudo apt install openssh-client"})
	}
	if onMac(goos) || either(goos) {
		s = append(s, Step{Say: "macOS has ssh in /usr/bin. Check that your PATH includes it."})
	}
	return s
}
