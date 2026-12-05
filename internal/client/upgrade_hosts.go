package client

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	// HostUpgradeCurrent means the host already has the wanted helper installed.
	HostUpgradeCurrent = "current"
	// HostUpgradeOutdated means the host has a different/older helper installed.
	HostUpgradeOutdated = "outdated"
	// HostUpgradeMissing means no helper is installed on the host.
	HostUpgradeMissing = "missing"
	// HostUpgradeUpgraded means host upgrade ran and succeeded during upgrade.
	HostUpgradeUpgraded = "upgraded"
	// HostUpgradeFailed means host upgrade ran and failed during upgrade.
	HostUpgradeFailed = "failed"
	// HostUpgradeStopped means the host's provider machine is stopped.
	HostUpgradeStopped = "stopped"
	// HostUpgradeUnreachable means the host could not be reached.
	HostUpgradeUnreachable = "unreachable"

	hostProbeTimeout     = 15 * time.Second
	hostProbeConcurrency = 4
)

// HostUpgradeStatus reports one saved host's helper version compared against
// the target client helper or version.
type HostUpgradeStatus struct {
	Host      string
	Installed string
	Wanted    string
	Status    string
	Command   string
	Error     string
}

// NeedsUpgrade reports whether h should be offered for `host upgrade`.
func (h HostUpgradeStatus) NeedsUpgrade() bool {
	return h.Status == HostUpgradeOutdated || h.Status == HostUpgradeMissing
}

// ProbeHostsForUpgrade checks each saved host's installed helper versions
// without waking stopped provider machines or installing anything.
// When wantHelper is non-empty, the host must have that exact helper version
// installed to count as current. Otherwise targetVer (e.g. "0.2.0") is matched
// by exact name or "<targetVer>-" prefix (for --dry-run before downloading).
func ProbeHostsForUpgrade(ctx context.Context, hosts []Host, wantHelper, targetVer string) []HostUpgradeStatus {
	if len(hosts) == 0 {
		return []HostUpgradeStatus{}
	}
	results := make([]HostUpgradeStatus, len(hosts))
	sem := make(chan struct{}, hostProbeConcurrency)
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func(idx int, host Host) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = HostUpgradeStatus{
					Host:   host.Name,
					Wanted: displayWantedHelper(wantHelper, targetVer),
					Status: HostUpgradeUnreachable,
					Error:  "cancelled",
				}
				return
			}
			results[idx] = probeOneHostForUpgrade(ctx, host, wantHelper, targetVer)
		}(i, h)
	}
	wg.Wait()
	return results
}

func probeOneHostForUpgrade(ctx context.Context, h Host, wantHelper, targetVer string) HostUpgradeStatus {
	wanted := displayWantedHelper(wantHelper, targetVer)
	pctx, cancel := context.WithTimeout(WithoutWake(ctx), hostProbeTimeout)
	defer cancel()

	t, err := HostTransport(pctx, h, false)
	if err != nil {
		return classifyHostProbeError(h.Name, wanted, err)
	}
	out, err := t.Run(pctx, hostHelperScanCommand(), nil)
	if err != nil {
		return classifyHostProbeError(h.Name, wanted, err)
	}
	cur, versions := parseHostHelperScan(string(out))
	return classifyHostHelper(h.Name, cur, versions, wantHelper, targetVer)
}

func classifyHostProbeError(hostName, wanted string, err error) HostUpgradeStatus {
	var ue *UserError
	if errors.As(err, &ue) {
		if ue.Code == "host_stopped" {
			return HostUpgradeStatus{
				Host:   hostName,
				Wanted: wanted,
				Status: HostUpgradeStopped,
				Error:  api.CleanText(ue.Msg, 200),
			}
		}
		return HostUpgradeStatus{
			Host:   hostName,
			Wanted: wanted,
			Status: HostUpgradeUnreachable,
			Error:  api.CleanText(ue.Msg, 200),
		}
	}
	return HostUpgradeStatus{
		Host:   hostName,
		Wanted: wanted,
		Status: HostUpgradeUnreachable,
		Error:  api.CleanText(err.Error(), 200),
	}
}

// hostHelperScanCommand returns a read-only POSIX shell command that lists the
// current helper symlink target and every installed helper folder under
// ~/.local/share/<brand>/bin without executing or modifying anything.
func hostHelperScanCommand() string {
	binDir := fmt.Sprintf(`"$HOME/.local/share/%s/bin"`, brand.Name)
	bin := brand.HostBinary
	return strings.Join([]string{
		"b=" + binDir,
		`cur=""`,
		`if [ -e "$b/current/` + bin + `" ]; then c=$(readlink "$b/current" 2>/dev/null || true); c=${c%/}; cur=${c##*/}; fi`,
		`printf 'CUR=%s\n' "$cur"`,
		`for cand in "$b"/*/` + bin + `; do [ -x "$cand" ] || continue; d=${cand%/*}; v=${d##*/}; [ "$v" = "current" ] && continue; printf 'VER=%s\n' "$v"; done`,
		"true",
	}, "; ")
}

func parseHostHelperScan(raw string) (current string, versions []string) {
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "CUR="); ok {
			current = api.CleanText(strings.TrimSpace(v), 128)
		} else if v, ok := strings.CutPrefix(line, "VER="); ok {
			clean := api.CleanText(strings.TrimSpace(v), 128)
			if clean != "" && !seen[clean] {
				seen[clean] = true
				versions = append(versions, clean)
			}
		}
	}
	slices.Sort(versions)
	return current, versions
}

func classifyHostHelper(hostName, current string, versions []string, wantHelper, targetVer string) HostUpgradeStatus {
	wanted := displayWantedHelper(wantHelper, targetVer)
	cmd := brand.Name + " host upgrade " + ShellQuote(hostName)

	installed := current
	if installed == "" && len(versions) > 0 {
		installed = versions[len(versions)-1]
	}
	if installed == "" && len(versions) == 0 {
		return HostUpgradeStatus{
			Host:    hostName,
			Wanted:  wanted,
			Status:  HostUpgradeMissing,
			Command: cmd,
		}
	}

	if wantHelper != "" {
		if current == wantHelper || slices.Contains(versions, wantHelper) {
			return HostUpgradeStatus{
				Host:      hostName,
				Installed: wantHelper,
				Wanted:    wanted,
				Status:    HostUpgradeCurrent,
			}
		}
		return HostUpgradeStatus{
			Host:      hostName,
			Installed: installed,
			Wanted:    wanted,
			Status:    HostUpgradeOutdated,
			Command:   cmd,
		}
	}

	if matched, ok := matchingHelperVersion(current, versions, targetVer); ok {
		return HostUpgradeStatus{
			Host:      hostName,
			Installed: matched,
			Wanted:    wanted,
			Status:    HostUpgradeCurrent,
		}
	}
	return HostUpgradeStatus{
		Host:      hostName,
		Installed: installed,
		Wanted:    wanted,
		Status:    HostUpgradeOutdated,
		Command:   cmd,
	}
}

func matchingHelperVersion(current string, versions []string, targetVer string) (string, bool) {
	clean := strings.TrimPrefix(strings.TrimSpace(targetVer), "v")
	if clean == "" {
		return "", false
	}
	matches := func(v string) bool {
		if v == clean {
			return true
		}
		suffix, ok := strings.CutPrefix(v, clean+"-")
		return ok && isHelperHashSuffix(suffix)
	}
	if matches(current) {
		return current, true
	}
	for _, v := range versions {
		if matches(v) {
			return v, true
		}
	}
	return "", false
}

// isHelperHashSuffix matches the 8-hex-character helper digest suffix appended
// by HelperVersion (for example "deadbeef"), so prerelease helpers such as
// "0.2.0-rc.1-deadbeef" do not match final release "0.2.0".
func isHelperHashSuffix(s string) bool {
	if len(s) != 8 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func displayWantedHelper(wantHelper, targetVer string) string {
	if wantHelper != "" {
		return wantHelper
	}
	return strings.TrimPrefix(strings.TrimSpace(targetVer), "v")
}
