package sandbox

import (
	"fmt"
	"math"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

const (
	noroomMiB               int64 = 1 << 20
	noroomGiB               int64 = 1 << 30
	microVMFixedReserve     int64 = 128 * noroomMiB
	microVMPageTableDivisor int64 = 256
)

// NoRoomHintOptions describes the context of a no_room refusal for NoRoomHint.
type NoRoomHintOptions struct {
	// Verb is the command name: "fork" or "new" (defaults to "new").
	Verb string
	// Count is the number of copies requested (<= 1 for a single session).
	Count int
	// Started is how many copies already fit in this batch (0 when even the
	// first copy could not fit).
	Started int
	// Avail is the host's remaining room for sessions in bytes.
	Avail int64
	// Needed is the declared memory required by one copy in bytes.
	Needed int64
	// MicroVM reports whether microVM VMM overhead applies to each copy.
	MicroVM bool
	// SourceReclaimable is the declared memory that stopping a running fork
	// source session would free (0 when stopped or not forking).
	SourceReclaimable int64
}

// MicroVMReserve returns the host-side memory reserve outside guest RAM for a
// microvm with guestBytes of RAM (isolation spec 20.10, decision 0040):
//
//	reserve = 128 MiB + guestBytes / 256, rounded up to a whole MiB.
func MicroVMReserve(guestBytes int64) int64 {
	if guestBytes <= 0 {
		return microVMFixedReserve
	}
	ptBytes := (guestBytes + microVMPageTableDivisor - 1) / microVMPageTableDivisor
	ptMiB := (ptBytes + noroomMiB - 1) / noroomMiB
	return microVMFixedReserve + ptMiB*noroomMiB
}

// MicroVMUnitMemoryMax returns the systemd unit MemoryMax for a microvm with
// guestBytes of guest RAM (isolation spec 20.10, decision 0040).
func MicroVMUnitMemoryMax(guestBytes int64) int64 {
	return guestBytes + MicroVMReserve(guestBytes)
}

// SessionReservedMemory returns the admission memory footprint for a live
// primary session: declared guest memory (plus microVM VMM overhead,
// defaulting to 1 GiB when unset) for walled sandboxes, and live memoryCurrent
// for unwalled sessions (isolation spec 14.10.3, 20.10).
func SessionReservedMemory(wall *api.WallInfo, memoryMax, memoryCurrent int64) int64 {
	if api.IsWalled(wall) {
		if wall.Level == api.LevelMicroVM {
			mem := memoryMax
			if mem <= 0 {
				mem = noroomGiB
			}
			return MicroVMUnitMemoryMax(mem)
		}
		if memoryMax > 0 {
			return memoryMax
		}
		return 0
	}
	if memoryCurrent > 0 {
		return memoryCurrent
	}
	return 0
}

// MaxGuestMemoryForRoom returns the largest whole-MiB guest memory size
// (>= api.MinMemoryMax) whose declared admission footprint fits in room bytes,
// or 0 when even api.MinMemoryMax does not fit.
func MaxGuestMemoryForRoom(room int64, microVM bool) int64 {
	if room < api.MinMemoryMax {
		return 0
	}
	if !microVM {
		return (room / noroomMiB) * noroomMiB
	}
	if MicroVMUnitMemoryMax(api.MinMemoryMax) > room {
		return 0
	}
	lo := api.MinMemoryMax / noroomMiB
	hi := room / noroomMiB
	for lo < hi {
		mid := lo + (hi-lo+1)/2
		if MicroVMUnitMemoryMax(mid*noroomMiB) <= room {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo * noroomMiB
}

// DefaultWalledMemory returns the effective default guest memory cap for a
// walled sandbox when neither flags nor config specify an explicit size
// (decision 0042). It caps agentDefault at the host's session ceiling for the
// chosen wall (accounting for microvm VMM overhead when microVM is true) so a
// default session fits on an empty small host without shrinking explicit
// requests or shrinking to remaining free room. When hostSessionLimit <= 0 or
// cannot fit even api.MinMemoryMax, agentDefault is returned unchanged so host
// admission refuses consistently.
func DefaultWalledMemory(agentDefault, hostSessionLimit int64, microVM bool) int64 {
	if agentDefault <= 0 || hostSessionLimit <= 0 {
		return agentDefault
	}
	ceiling := MaxGuestMemoryForRoom(hostSessionLimit, microVM)
	if ceiling > 0 && ceiling < agentDefault {
		return ceiling
	}
	return agentDefault
}

// FormatMemoryFit formats guestBytes into a --memory flag value that parses
// via api.ParseMemoryMax to at most guestBytes (never rounding up), or "" when
// guestBytes is below api.MinMemoryMax.
func FormatMemoryFit(guestBytes int64) string {
	if guestBytes < api.MinMemoryMax {
		return ""
	}
	if guestBytes >= noroomGiB {
		tenths := (guestBytes * 10) / noroomGiB
		for tenths >= 10 {
			var s string
			if tenths%10 == 0 {
				s = fmt.Sprintf("%dG", tenths/10)
			} else {
				s = fmt.Sprintf("%d.%dG", tenths/10, tenths%10)
			}
			if parsed, err := api.ParseSize(s); err == nil && parsed <= guestBytes {
				return s
			}
			tenths--
		}
	}
	mib := guestBytes / noroomMiB
	if mib*noroomMiB < api.MinMemoryMax {
		return ""
	}
	return fmt.Sprintf("%dM", mib)
}

// NoRoomHint chooses an actionable Try: hint for a no_room refusal:
//   - when at least one copy of a --count batch already fit, only the count is
//     the problem -> fewer copies;
//   - when zero copies fit, fewer copies alone cannot help -> --memory <what fits>
//     when a smaller valid size fits in avail, or stopping a session when the
//     host has too little room left for even one minimum-size sandbox.
func NoRoomHint(opts NoRoomHintOptions) string {
	verb := strings.TrimSpace(opts.Verb)
	if verb == "" {
		verb = "new"
	}
	count := max(opts.Count, 1)
	avail := max(opts.Avail, 0)

	if opts.Started > 0 && count > 1 {
		return fmt.Sprintf("Stop a session you do not need, or %s with fewer copies.", verb)
	}

	fitAll := FormatMemoryFit(MaxGuestMemoryForRoom(avail/int64(count), opts.MicroVM))
	if fitAll != "" {
		return fmt.Sprintf("Run %s with --memory %s, or stop a session you do not need.", verb, fitAll)
	}
	if count > 1 {
		fitOne := FormatMemoryFit(MaxGuestMemoryForRoom(avail, opts.MicroVM))
		if fitOne != "" {
			return fmt.Sprintf("Run %s with --memory %s and fewer copies, or stop a session you do not need.", verb, fitOne)
		}
	}

	if verb == "fork" && opts.SourceReclaimable > 0 {
		afterStop := int64(math.MaxInt64)
		if avail <= math.MaxInt64-opts.SourceReclaimable {
			afterStop = avail + opts.SourceReclaimable
		}
		if opts.Needed > 0 && afterStop/int64(count) >= opts.Needed {
			return "Stop a session you do not need, or stop the source session first."
		}
		if fitAfter := FormatMemoryFit(MaxGuestMemoryForRoom(afterStop/int64(count), opts.MicroVM)); fitAfter != "" {
			return fmt.Sprintf("Stop a session you do not need, or stop the source session and fork with --memory %s.", fitAfter)
		}
		if count > 1 {
			if fitOneAfter := FormatMemoryFit(MaxGuestMemoryForRoom(afterStop, opts.MicroVM)); fitOneAfter != "" {
				return fmt.Sprintf("Stop a session you do not need, or stop the source session and fork with --memory %s.", fitOneAfter)
			}
		}
	}
	return "Stop a session you do not need."
}
