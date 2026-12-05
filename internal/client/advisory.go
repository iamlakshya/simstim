package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply"
)

// ActiveAdvisories returns the known-bad version list active for this client.
// When the embedded release manifest carries advisories, those are used;
// otherwise supply.DefaultAdvisories is used (isolation spec 20.9).
func ActiveAdvisories() []supply.Advisory {
	return AdvisoriesFromManifest(DefaultRuntimeManifest())
}

// AdvisoriesFromManifest converts rm.Advisories into supply.Advisory values,
// falling back to supply.DefaultAdvisories when rm carries none.
func AdvisoriesFromManifest(rm api.RuntimeManifest) []supply.Advisory {
	if len(rm.Advisories) == 0 {
		return supply.DefaultAdvisories()
	}
	out := make([]supply.Advisory, 0, len(rm.Advisories))
	for _, a := range rm.Advisories {
		out = append(out, supply.Advisory{
			ID:        a.ID,
			Kind:      a.Kind,
			Name:      a.Name,
			Before:    a.Before,
			Severity:  a.Severity,
			CVSS:      a.CVSS,
			Published: a.Published,
			URL:       a.URL,
		})
	}
	return out
}

// CheckStartAdvisories refuses a microvm or gvisor start when a runtime asset
// or the host's probed VMM, guest kernel or runsc matches a known advisory
// (isolation spec 20.9 #2).
func CheckStartAdvisories(ctx context.Context, conn *Conn, a NewArgs) error {
	wallLevel := strings.ToLower(strings.TrimSpace(a.Wall))
	if wallLevel != api.LevelMicroVM && wallLevel != api.LevelGVisor {
		return nil
	}
	advisories := ActiveAdvisories()
	if len(advisories) == 0 {
		return nil
	}
	hostName := ""
	if conn != nil {
		hostName = conn.Host.Name
	}
	if err := checkRuntimeAssetAdvisories(hostName, wallLevel, a.RuntimeAssets, advisories); err != nil {
		return err
	}
	if conn == nil || !conn.HasFeature("sandbox") {
		return nil
	}
	walls, err := conn.cachedWallProbes(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var ue *UserError
		if errors.As(err, &ue) && ue.Code == "unknown_op" {
			DebugLog().Warn("skipped host wall advisory probe: sandbox.probe unsupported", "host", hostName)
			return nil
		}
		hint := brand.Name + " host doctor"
		if hostName != "" {
			hint += " " + ShellQuote(hostName)
		}
		return &UserError{
			Msg:  fmt.Sprintf("could not check %s runtime versions for known advisories: %s", CleanLine(hostName), CleanLine(err.Error())),
			Hint: hint,
			Code: "advisory_probe_failed",
			Kind: KindFailed,
		}
	}
	return checkProbedWallAdvisories(hostName, wallLevel, walls, advisories)
}

func checkRuntimeAssetAdvisories(hostName, wallLevel string, assets []api.RuntimeAsset, advisories []supply.Advisory) error {
	for _, it := range assets {
		if !assetAppliesToWall(wallLevel, it.Kind) {
			continue
		}
		if matches := supply.MatchingAdvisories(it.Kind, it.Name, it.Version, advisories); len(matches) > 0 {
			return runtimeAdvisoryError(hostName, it.Name, it.Version, matches[0])
		}
	}
	return nil
}

func checkProbedWallAdvisories(hostName, wallLevel string, walls []api.WallProbe, advisories []supply.Advisory) error {
	for _, w := range walls {
		if !w.OK || !strings.EqualFold(w.Level, wallLevel) {
			continue
		}
		switch wallLevel {
		case api.LevelMicroVM:
			vmmName := supply.NormalizeItemName(supply.KindVMM, w.Driver)
			if matches := supply.MatchingAdvisories(supply.KindVMM, vmmName, w.Version, advisories); len(matches) > 0 {
				return runtimeAdvisoryError(hostName, vmmName, w.Version, matches[0])
			}
			if kver := probedKernelVersion(w.Facts); kver != "" {
				if matches := supply.MatchingAdvisories(supply.KindKernel, "guest", kver, advisories); len(matches) > 0 {
					return runtimeAdvisoryError(hostName, "guest kernel", kver, matches[0])
				}
			}
		case api.LevelGVisor:
			if matches := supply.MatchingAdvisories(supply.KindGVisor, "runsc", w.Version, advisories); len(matches) > 0 {
				return runtimeAdvisoryError(hostName, "runsc", w.Version, matches[0])
			}
		}
	}
	return nil
}

// probedKernelVersion extracts a guest kernel version from wall probe facts,
// reading kernel_version first and falling back to extracting "-k<ver>" from a
// legacy runtime path without ever parsing arbitrary path digits as a version.
func probedKernelVersion(facts map[string]string) string {
	if v := strings.TrimSpace(facts["kernel_version"]); v != "" {
		return v
	}
	raw := strings.TrimSpace(facts["kernel"])
	if raw == "" {
		return ""
	}
	if kv := supply.KernelVersionFromRuntime(raw); kv != "" {
		return kv
	}
	if strings.ContainsAny(raw, `/\`) {
		return ""
	}
	return raw
}

func assetAppliesToWall(wallLevel, kind string) bool {
	switch wallLevel {
	case api.LevelMicroVM:
		return kind == supply.KindVMM || kind == supply.KindKernel
	case api.LevelGVisor:
		return kind == supply.KindGVisor
	default:
		return false
	}
}

func runtimeAdvisoryError(hostName, itemName, itemVersion string, adv supply.Advisory) *UserError {
	name := CleanLine(itemName)
	ver := CleanLine(itemVersion)
	host := CleanLine(hostName)
	msg := fmt.Sprintf("%s %s on %s has a known advisory: %s", name, ver, host, CleanLine(adv.ID))
	if host == "" {
		msg = fmt.Sprintf("%s %s has a known advisory: %s", name, ver, CleanLine(adv.ID))
	}
	hint := brand.Name + " host upgrade"
	if hostName != "" {
		hint += " " + ShellQuote(hostName)
	}
	return &UserError{
		Msg:  msg,
		Hint: hint,
		Code: "runtime_advisory",
		Kind: KindRefused,
	}
}

func (c *Conn) cachedWallProbes(ctx context.Context) ([]api.WallProbe, error) {
	c.mu.Lock()
	if c.wallProbed {
		out := append([]api.WallProbe(nil), c.wallProbes...)
		c.mu.Unlock()
		return out, nil
	}
	c.mu.Unlock()

	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	p, err := c.CapProbe(pctx, "")
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.wallProbed = true
	c.wallProbes = append([]api.WallProbe(nil), p.Walls...)
	c.mu.Unlock()
	return p.Walls, nil
}

// SessionAdvisories returns the active advisories affecting a running session's
// recorded runtime or helper version (isolation spec 20.9 #3 and 14.11.2).
func SessionAdvisories(s Session) []supply.Advisory {
	return SessionAdvisoriesWith(s, ActiveAdvisories())
}

// SessionAdvisoriesWith matches a running session against list. Ended sessions
// return nil.
func SessionAdvisoriesWith(s Session, list []supply.Advisory) []supply.Advisory {
	if Ended(s) || len(list) == 0 {
		return nil
	}
	var out []supply.Advisory
	seen := map[string]bool{}
	add := func(matches []supply.Advisory) {
		for _, a := range matches {
			if !seen[a.ID] {
				seen[a.ID] = true
				out = append(out, a)
			}
		}
	}
	if s.HostVersion != "" {
		add(supply.MatchingAdvisories(supply.KindTerminal, supply.TerminalLibraryName(), s.HostVersion, list))
	}
	if s.Wall != nil {
		switch strings.ToLower(strings.TrimSpace(s.Wall.Level)) {
		case api.LevelMicroVM:
			vmmName := supply.NormalizeItemName(supply.KindVMM, s.Wall.Driver)
			if vmmName != "" && s.Wall.Version != "" {
				add(supply.MatchingAdvisories(supply.KindVMM, vmmName, s.Wall.Version, list))
			}
			if kver := sessionKernelVersion(s.Wall); kver != "" {
				add(supply.MatchingAdvisories(supply.KindKernel, "guest", kver, list))
			}
		case api.LevelGVisor:
			if s.Wall.Version != "" {
				add(supply.MatchingAdvisories(supply.KindGVisor, "runsc", s.Wall.Version, list))
			}
		}
	}
	return out
}

func sessionKernelVersion(w *api.WallInfo) string {
	if w == nil {
		return ""
	}
	if v := strings.TrimSpace(w.KernelVersion); v != "" {
		return v
	}
	return supply.KernelVersionFromRuntime(w.Runtime)
}

// AdvisoryIDs joins advisory IDs for display in ls, show and the launcher.
func AdvisoryIDs(advs []supply.Advisory) string {
	ids := make([]string, 0, len(advs))
	for _, a := range advs {
		ids = append(ids, CleanLine(a.ID))
	}
	return strings.Join(ids, ", ")
}

// AdvisoryHealthCheck produces the "advisory" health check warning when any
// running session matches list (isolation spec 14.11.1 and 20.9 #4).
func AdvisoryHealthCheck(sessions []Session, list []supply.Advisory) (api.Check, bool) {
	var parts []string
	for _, s := range sessions {
		matches := SessionAdvisoriesWith(s, list)
		if len(matches) == 0 {
			continue
		}
		label := CleanLine(s.Name)
		if label == "" {
			label = CleanLine(s.ID)
		}
		parts = append(parts, fmt.Sprintf("%s (%s)", label, AdvisoryIDs(matches)))
	}
	if len(parts) == 0 {
		return api.Check{}, false
	}
	return api.Check{
		ID:     "session-advisory",
		Name:   "advisory",
		OK:     false,
		Detail: "running sessions match known advisories: " + strings.Join(parts, "; "),
		Fix:    "end each affected session when it is idle and start a new one",
	}, true
}

// ProbedWallAdvisoryCheck warns in host doctor when a host's probed VMM, guest
// kernel or runsc matches list (isolation spec 20.9 #2 and #4).
func ProbedWallAdvisoryCheck(hostName string, walls []api.WallProbe, list []supply.Advisory) (api.Check, bool) {
	for _, lvl := range []string{api.LevelMicroVM, api.LevelGVisor} {
		if err := checkProbedWallAdvisories(hostName, lvl, walls, list); err != nil {
			var ue *UserError
			if errors.As(err, &ue) {
				return api.Check{
					ID:     "runtime-advisory",
					Name:   "advisory",
					OK:     false,
					Detail: ue.Msg,
					Fix:    ue.Hint,
				}, true
			}
		}
	}
	return api.Check{}, false
}

// RuntimePinChecksFromManifest builds host doctor pin-age checks from a
// release manifest whose items carry Released dates (isolation spec 20.9 #5).
func RuntimePinChecksFromManifest(rm api.RuntimeManifest, now time.Time) []api.Check {
	seen := map[string]bool{}
	var out []api.Check
	for _, it := range rm.Items {
		if strings.TrimSpace(it.Released) == "" || it.Name == "ch-remote" {
			continue
		}
		key := it.Kind + ":" + it.Name + ":" + it.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		detail, fix, ok, valid := supply.PinAgeCheck(supply.RuntimePinAge{
			Kind:     it.Kind,
			Name:     it.Name,
			Version:  it.Version,
			Released: it.Released,
			EOL:      it.EOL,
		}, now)
		if !valid {
			continue
		}
		slug := api.CheckSlug(it.Name)
		if slug == "" {
			slug = api.CheckSlug(it.Kind)
		}
		out = append(out, api.Check{ID: "runtime-pin-" + slug, Name: "runtime pin", OK: ok, Detail: detail, Fix: fix})
	}
	return out
}

// CheckXTVersionReply checks a laptop terminal's XTVERSION reply against
// laptop_terminal entries in list and writes a warning to warn when matched
// (isolation spec 7.7 and 20.9 #3).
func CheckXTVersionReply(reply string, warn io.Writer, list []supply.Advisory) []supply.Advisory {
	name, ver, matches := supply.MatchXTVersion(reply, list)
	if len(matches) == 0 {
		return nil
	}
	if warn != nil {
		fmt.Fprintf(warn, "Warning: your terminal (%s %s) matches a known advisory: %s.\nTry: update your terminal before attaching to untrusted sessions.\n",
			CleanLine(name), CleanLine(ver), AdvisoryIDs(matches))
	}
	return matches
}
