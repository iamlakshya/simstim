package tui

import (
	"context"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestGlowingTracksLoadedHostsCount(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{
		{Name: "a", SSH: "a"},
		{Name: "b", SSH: "b"},
	}
	m := New(context.Background(), be, Options{Now: func() time.Time { return time.Unix(1700000000, 0) }})
	defer m.Close()

	if !m.glowing() || m.loadedHosts != 0 {
		t.Fatalf("initial: glowing=%v loadedHosts=%d, want true / 0", m.glowing(), m.loadedHosts)
	}
	ha := m.hostByName("a")
	m.markHostLoaded(ha)
	m.markHostLoaded(ha) // idempotent
	if m.glowing() || m.loadedHosts != 1 {
		t.Fatalf("after loading a: glowing=%v loadedHosts=%d, want false / 1", m.glowing(), m.loadedHosts)
	}
	_ = m.removeHost("a")
	if !m.glowing() || m.loadedHosts != 0 {
		t.Fatalf("after removing loaded host a: glowing=%v loadedHosts=%d, want true / 0", m.glowing(), m.loadedHosts)
	}
	_ = m.removeHost("b")
	if m.glowing() || m.loadedHosts != 0 {
		t.Fatalf("with no hosts left: glowing=%v loadedHosts=%d, want false / 0", m.glowing(), m.loadedHosts)
	}
}
