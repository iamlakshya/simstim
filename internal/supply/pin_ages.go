package supply

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/guest"
)

// RuntimePinAge describes one pinned runtime's release and support dates so
// host doctor can report its age and end-of-life date (isolation spec 20.9).
type RuntimePinAge struct {
	Kind     string
	Name     string
	Version  string
	Released string // YYYY-MM-DD
	EOL      string // YYYY-MM-DD, optional
}

var defaultRuntimePinsCache struct {
	once sync.Once
	ages []RuntimePinAge
	err  error
}

// DefaultRuntimePins returns a copy of the runtime pin dates derived directly
// from the embedded guest/supply.lock (single source of truth, decision 0064).
func DefaultRuntimePins() ([]RuntimePinAge, error) {
	defaultRuntimePinsCache.once.Do(func() {
		lock, err := ParseLock(guest.SupplyLock)
		if err != nil {
			defaultRuntimePinsCache.err = fmt.Errorf("supply: parse embedded guest/supply.lock: %w", err)
			return
		}
		defaultRuntimePinsCache.ages = RuntimePinsFromLock(lock)
	})
	if defaultRuntimePinsCache.err != nil {
		return nil, defaultRuntimePinsCache.err
	}
	return slices.Clone(defaultRuntimePinsCache.ages), nil
}

// RuntimePinsFromLock extracts RuntimePinAge entries from a parsed lock.
func RuntimePinsFromLock(l Lock) []RuntimePinAge {
	out := make([]RuntimePinAge, 0, len(l.VMMs)+2)
	for _, v := range l.VMMs {
		if rel := v.ReleasedString(); rel != "" {
			out = append(out, RuntimePinAge{
				Kind:     KindVMM,
				Name:     v.Name,
				Version:  v.Version,
				Released: rel,
				EOL:      v.EOLString(),
			})
		}
	}
	if rel := l.Kernel.ReleasedString(); rel != "" {
		out = append(out, RuntimePinAge{
			Kind:     KindKernel,
			Name:     "guest",
			Version:  l.Kernel.Version,
			Released: rel,
		})
	}
	for _, p := range l.Pins {
		if !strings.EqualFold(p.Name, KindGVisor) {
			continue
		}
		rel := p.ReleasedString()
		if rel == "" {
			rel = datedReleaseString(p.Ref)
		}
		if rel != "" {
			out = append(out, RuntimePinAge{
				Kind:     KindGVisor,
				Name:     "runsc",
				Version:  p.Ref,
				Released: rel,
			})
		}
	}
	return out
}

func datedReleaseString(ref string) string {
	s := stripLeadingNonDigits(strings.TrimSpace(ref))
	if len(s) < 8 {
		return ""
	}
	t, err := time.Parse("20060102", s[:8])
	if err != nil {
		return ""
	}
	return t.Format("2006-01-02")
}

// FormatPinAge formats a runtime pin's age and optional end-of-life date for
// host doctor (isolation spec 20.9 #5), for example:
// "cloud-hypervisor 55.0: 10 days old, fixes until 2027-02-11".
func FormatPinAge(pin RuntimePinAge, now time.Time) (detail string, eolPast bool, ok bool) {
	rel, err := time.Parse("2006-01-02", strings.TrimSpace(pin.Released))
	if err != nil {
		return "", false, false
	}
	today := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	days := max(int(today.Sub(rel)/(24*time.Hour)), 0)
	ageWord := "days"
	if days == 1 {
		ageWord = "day"
	}
	label := strings.TrimSpace(pin.Name)
	if v := strings.TrimSpace(pin.Version); v != "" {
		label += " " + v
	}
	detail = fmt.Sprintf("%s: %d %s old", label, days, ageWord)
	if eolStr := strings.TrimSpace(pin.EOL); eolStr != "" {
		if eol, err := time.Parse("2006-01-02", eolStr); err == nil {
			if today.After(eol) {
				eolPast = true
				detail += ", past end of support (" + eolStr + ")"
			} else {
				detail += ", fixes until " + eolStr
			}
		}
	}
	return detail, eolPast, true
}

// PinAgeCheck formats pin as a host doctor check detail, optional fix hint
// when past end-of-life, and OK status.
func PinAgeCheck(pin RuntimePinAge, now time.Time) (detail, fix string, ok, valid bool) {
	detail, eolPast, valid := FormatPinAge(pin, now)
	if !valid {
		return "", "", false, false
	}
	if eolPast {
		return detail, "update the client and run host upgrade", false, true
	}
	return detail, "", true, true
}

// KernelVersionFromRuntime extracts the guest kernel version from a runtime
// label or legacy runtime path such as "chv-v55.0-k6.18.62",
// "chv55.0-fc1.18.0-k6.18.62-gv20261123.1", or
// ".../artefacts/runtime/chv-v55.0-k6.18.62/vmlinux" -> "6.18.62".
func KernelVersionFromRuntime(runtimeLabel string) string {
	s := runtimeLabel
	for {
		idx := strings.Index(s, "-k")
		if idx < 0 {
			return ""
		}
		rest := s[idx+2:]
		cand := rest
		if cut := strings.IndexAny(cand, "-/\\"); cut >= 0 {
			cand = cand[:cut]
		}
		cand = strings.TrimSpace(cand)
		if len(cand) > 0 && cand[0] >= '0' && cand[0] <= '9' {
			if _, ok := ParseVersionParts(cand); ok {
				return cand
			}
		}
		s = rest
	}
}
