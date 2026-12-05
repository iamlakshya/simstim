package tui

import (
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestLauncherEnterPassesForwardPortsSettingToAttach(t *testing.T) {
	t.Run("configured attached", func(t *testing.T) {
		hs := sessions(t, 80, 24)
		s := client.DefaultSettings()
		s.UI.Motion = "off"
		hs.be.customSettings = &s
		hs.key("enter")
		if len(hs.be.attached) != 1 {
			t.Fatalf("attached = %d, want 1", len(hs.be.attached))
		}
		if got := hs.be.attached[0].Settings.Sessions.ForwardPorts; got != api.ForwardPortsAttached {
			t.Fatalf("ForwardPorts = %q, want %q", got, api.ForwardPortsAttached)
		}
	})

	t.Run("configured off", func(t *testing.T) {
		hs := sessions(t, 80, 24)
		s := client.DefaultSettings()
		s.UI.Motion = "off"
		s.Sessions.ForwardPorts = api.ForwardPortsOff
		hs.be.customSettings = &s
		hs.key("enter")
		if len(hs.be.attached) != 1 {
			t.Fatalf("attached = %d, want 1", len(hs.be.attached))
		}
		if got := hs.be.attached[0].Settings.Sessions.ForwardPorts; got != api.ForwardPortsOff {
			t.Fatalf("ForwardPorts = %q, want %q", got, api.ForwardPortsOff)
		}
	})
}
