package tui

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/provider/docker"
	"github.com/iamlakshya/simstim/internal/provider/e2b"
	"github.com/iamlakshya/simstim/internal/provider/lima"
)

// The demo's guided setup: every place looks ready, and nothing is made,
// checked or changed on this computer.

func (b *demoBackend) Local() onboard.Local { return demoLocal{} }

type demoLocal struct{}

var demoProviders = []provider.Provider{lima.Provider{}, docker.Provider{}, e2b.Provider{}}

func (demoLocal) Places() []onboard.Place {
	return onboard.Places(onboard.Probe{
		GOOS:             "darwin",
		Has:              func(n string) bool { return n != "limactl" },
		SSHHosts:         []string{"homelab", "gcp-dev", "hetzner-box", "work-vm", "pi"},
		CredentialSource: func(string) string { return "" },
		Providers:        demoProviders,
	})
}

func (demoLocal) PublicKey() string       { return "~/.ssh/id_ed25519.pub" }
func (demoLocal) HasSSHHost(string) bool  { return false }
func (demoLocal) AddSSHHost(string) error { return nil }
func (demoLocal) SSHWorks(ctx context.Context, _ string) error {
	return demoWait(ctx, 400*time.Millisecond)
}
func (demoLocal) PowersOffWhenIdle(kind string) bool {
	return onboard.System{Providers: demoProviders}.PowersOffWhenIdle(kind)
}
func (demoLocal) SetIdle(context.Context, client.Host) (string, error) {
	return "powers off after 30m idle", nil
}

func (demoLocal) Create(ctx context.Context, kind, name string, out io.Writer) (client.Host, error) {
	for _, l := range []string{"Starting the container", "Adding the user", "Done"} {
		fmt.Fprintf(out, "  %s\n", l)
		if err := demoWait(ctx, 500*time.Millisecond); err != nil {
			return client.Host{}, err
		}
	}
	return client.Host{Name: name, SSH: name}, nil
}

// AgentChecks says the demo host has Claude Code, logged in, and Codex,
// not logged in.
func (c *demoConn) AgentChecks(context.Context) ([]client.AgentCheck, error) {
	return []client.AgentCheck{
		{Kind: "claude", Title: "Claude Code", Support: "first-class", Installed: true, OnPath: true, Path: "/home/me/.local/bin/claude", Login: api.LoginYes, LoginHow: "`claude auth status` says so"},
		{Kind: "codex", Title: "Codex", Support: "first-class", Installed: true, OnPath: true, Path: "/home/me/.local/bin/codex", Login: api.LoginNo, LoginHow: "`codex login status` says not"},
		{Kind: "opencode", Title: "opencode", Support: "supported"},
		{Kind: "antigravity", Title: "Antigravity CLI", Support: "supported"},
	}, nil
}
