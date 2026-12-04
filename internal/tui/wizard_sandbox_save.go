package tui

import (
	"context"
	"maps"
	"slices"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// hostCASUpdater is optionally implemented by a Backend to update a saved host
// only while hosts.toml still matches expected, preventing stale wizard writes
// from clobbering concurrent edits.
type hostCASUpdater interface {
	SaveHostIfUnchanged(ctx context.Context, expected *client.Host, host client.Host) error
}

func (b realBackend) SaveHostIfUnchanged(ctx context.Context, expected *client.Host, h client.Host) error {
	st := b.eng().Store()
	unlock, err := st.LockHost(ctx, h.Name, "launcher")
	if err != nil {
		return err
	}
	defer unlock()
	return st.SaveHostIfUnchanged(ctx, expected, h)
}

func cloneWizardHost(h client.Host) client.Host {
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
	if h.Prepared != nil {
		pr := *h.Prepared
		cp.Prepared = &pr
	}
	if h.Place != nil {
		pl := *h.Place
		if h.Place.Pool != nil {
			b := *h.Place.Pool
			pl.Pool = &b
		}
		if h.Place.Features != nil {
			pl.Features = slices.Clone(h.Place.Features)
		}
		if h.Place.Mandatory != nil {
			pl.Mandatory = slices.Clone(h.Place.Mandatory)
		}
		cp.Place = &pl
	}
	return cp
}

func (w *wizard) buildPreparedRecord(level, afterRoot string, res api.PrepareResult, at time.Time) *client.HostPrepared {
	rt := res.Runtime
	if rt == "" && w.sandboxProbe != nil && len(w.sandboxProbe.Runtimes) > 0 {
		rt = w.sandboxProbe.Runtimes[len(w.sandboxProbe.Runtimes)-1]
	}
	if rt == "" {
		rt = w.sandboxRTLabel
	}
	arch := res.Arch
	if arch == "" && w.sandboxProbe != nil {
		arch = w.sandboxProbe.Arch
	}
	if arch == "" {
		arch = w.plat.Arch
	}
	mem := res.MemTotal
	if mem <= 0 && w.sandboxProbe != nil {
		mem = w.sandboxProbe.MemTotal
	}
	return &client.HostPrepared{
		Level:          level,
		LevelAfterRoot: afterRoot,
		Runtime:        rt,
		Arch:           arch,
		MemTotal:       mem,
		PreparedAt:     at,
	}
}

func (w *wizard) saveSandboxHost(m *Model) tea.Cmd {
	ctx, seq := w.beginSandboxOp(m)
	be, hostCfg := m.be, cloneWizardHost(w.host)
	var expected *client.Host
	if w.savedHost != nil {
		prev := cloneWizardHost(*w.savedHost)
		expected = &prev
	}
	return m.bgCmdFrom(ctx, func(cctx context.Context) tea.Msg {
		if err := cctx.Err(); err != nil {
			return sandboxSavedMsg{owner: w, seq: seq, host: hostCfg, err: err}
		}
		var err error
		if cas, ok := be.(hostCASUpdater); ok && expected != nil {
			err = cas.SaveHostIfUnchanged(cctx, expected, hostCfg)
		} else {
			err = be.SaveHost(cctx, hostCfg)
		}
		return sandboxSavedMsg{owner: w, seq: seq, host: hostCfg, err: err}
	})
}

func (w *wizard) onSandboxSaved(m *Model, msg sandboxSavedMsg) tea.Cmd {
	if !w.owns(msg.owner, msg.seq) || w.step != wzSandboxes || !w.run {
		return nil
	}
	w.run = false
	w.finishOp()
	if msg.err != nil {
		w.err = msg.err
		return nil
	}
	saved := cloneWizardHost(msg.host)
	w.savedHost = &saved
	if h := m.hostByName(w.host.Name); h != nil {
		h.host = msg.host
		if msg.host.Name != w.host.Name {
			m.syncHostIndex()
		}
		m.rowCache.valid = false
		m.searchCache.valid = false
	}
	return w.finishSandboxesToReady(m)
}
