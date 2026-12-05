package tui

// emptyState explains an empty sessions list, and what to do next.
func (m *Model) emptyState(cw int) []string {
	h := m.selectedHost()
	if h == nil {
		loaded, connecting := false, false
		for _, x := range m.hosts {
			loaded = loaded || x.loaded
			connecting = connecting || x.status == stConnecting
		}
		var out []string
		switch {
		case loaded && m.hideExited:
			out = append(out, sFaint.Render("No running sessions."))
			if k := m.cmdKey("view: toggle ended"); k != "" {
				out = append(out, "", keyHint(k, "show ended sessions"))
			}
		case loaded:
			out = append(out, sFaint.Render("No sessions yet."))
			if k := m.cmdKey("session: new"); k != "" {
				out = append(out, "", keyHint("esc", "pick a host, then "+k+" for a new session"))
			} else {
				out = append(out, "", keyHint("esc", "pick a host to start a session"))
			}
		case connecting:
			out = append(out, sAccent.Render(m.spinner())+" "+m.shimmer("Connecting…"))
		}
		for _, x := range m.hosts {
			if x.status == stOffline || x.status == stFailed {
				out = append(out, sFaint.Render(trunc(glyphOffline+" "+x.name()+" is offline.", cw)))
			}
		}
		return out
	}
	switch {
	case h.status == stOffline || h.status == stFailed:
		return m.hostError(h, cw)
	case !h.loaded:
		return []string{sAccent.Render(m.spinner()) + " " + m.shimmer(trunc("Connecting to "+h.name()+"…", cw-2))}
	case len(h.sessions) > 0 && m.hideExited:
		if k := m.cmdKey("view: toggle ended"); k != "" {
			return []string{sFaint.Render("No running sessions."), "", keyHint(k, "show ended sessions")}
		}
		return []string{sFaint.Render("No running sessions.")}
	default:
		if k := m.cmdKey("session: new"); k != "" {
			return []string{sFaint.Render(trunc("No sessions on "+h.name()+" yet.", cw)), "", keyHint(k, "start one from a single line, like: claude ~/src/app")}
		}
		return []string{sFaint.Render(trunc("No sessions on "+h.name()+" yet.", cw))}
	}
}
