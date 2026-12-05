package sandbox

import (
	"strings"
	"testing"
	"unicode"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestMaxGuestMemoryAndFormatMemoryFitNeverExceedsRoom(t *testing.T) {
	const (
		mib int64 = 1 << 20
		gib int64 = 1 << 30
	)
	rooms := []int64{
		0,
		100 * mib,
		255 * mib,
		256 * mib,
		384 * mib,
		385 * mib,
		512 * mib,
		768 * mib,
		1023 * mib,
		1 * gib,
		1305 * mib, // ~1.274 GiB (host-a after 1.5G)
		1536 * mib,
		2 * gib,
		2979004416, // host-a 2.8 GiB session cap
		4 * gib,
		10 * gib,
		64 * gib,
	}
	for _, microVM := range []bool{false, true} {
		for _, room := range rooms {
			maxGuest := MaxGuestMemoryForRoom(room, microVM)
			fit := FormatMemoryFit(maxGuest)
			minRoom := int64(api.MinMemoryMax)
			if microVM {
				minRoom = MicroVMUnitMemoryMax(api.MinMemoryMax)
			}
			if room < minRoom {
				if maxGuest != 0 || fit != "" {
					t.Errorf("microVM=%v room=%d: got maxGuest=%d fit=%q, want 0/empty", microVM, room, maxGuest, fit)
				}
				continue
			}
			if maxGuest < api.MinMemoryMax || fit == "" {
				t.Fatalf("microVM=%v room=%d: got maxGuest=%d fit=%q, want valid fit", microVM, room, maxGuest, fit)
			}
			parsed, err := api.ParseMemoryMax(fit)
			if err != nil {
				t.Fatalf("microVM=%v room=%d: ParseMemoryMax(%q) err = %v", microVM, room, fit, err)
			}
			if parsed < api.MinMemoryMax {
				t.Errorf("microVM=%v room=%d: ParseMemoryMax(%q) = %d < MinMemoryMax", microVM, room, fit, parsed)
			}
			footprint := parsed
			if microVM {
				footprint = MicroVMUnitMemoryMax(parsed)
			}
			if footprint > room {
				t.Errorf("microVM=%v room=%d: fit %q parses to %d (footprint %d > room %d)", microVM, room, fit, parsed, footprint, room)
			}
		}
	}

	if got := FormatMemoryFit(1 * gib); got != "1G" {
		t.Errorf("FormatMemoryFit(1 GiB) = %q, want 1G", got)
	}
	if got := FormatMemoryFit(2 * gib); got != "2G" {
		t.Errorf("FormatMemoryFit(2 GiB) = %q, want 2G", got)
	}
	if got := FormatMemoryFit(1305 * mib); got != "1.2G" {
		t.Errorf("FormatMemoryFit(1305 MiB) = %q, want 1.2G", got)
	}
	if got := FormatMemoryFit(MaxGuestMemoryForRoom(1*gib, true)); got != "892M" {
		t.Errorf("FormatMemoryFit(1 GiB microvm room) = %q, want 892M", got)
	}

	// DefaultWalledMemory caps unset/auto defaults at the host's session ceiling
	// for the wall (including microvm reserve) without shrinking below MinMemoryMax
	// or when the host ceiling already fits the agent default.
	const hostACap int64 = 2979004416 // ~2.774 GiB on a 3.8 GiB host
	if got := DefaultWalledMemory(4*gib, hostACap, false); got != (hostACap/mib)*mib {
		t.Errorf("DefaultWalledMemory(4GiB, hostA, process) = %d, want %d", got, (hostACap/mib)*mib)
	}
	wantMicroVM := MaxGuestMemoryForRoom(hostACap, true)
	if got := DefaultWalledMemory(4*gib, hostACap, true); got != wantMicroVM || MicroVMUnitMemoryMax(got) > hostACap {
		t.Errorf("DefaultWalledMemory(4GiB, hostA, microvm) = %d (unit=%d), want %d <= %d", got, MicroVMUnitMemoryMax(got), wantMicroVM, hostACap)
	}
	if got := DefaultWalledMemory(4*gib, 4*gib, true); got != MaxGuestMemoryForRoom(4*gib, true) || MicroVMUnitMemoryMax(got) > 4*gib {
		t.Errorf("DefaultWalledMemory(4GiB, 4GiB, microvm) = %d (unit=%d), want fit <= 4GiB", got, MicroVMUnitMemoryMax(got))
	}
	if got := DefaultWalledMemory(4*gib, 6*gib, true); got != 4*gib {
		t.Errorf("DefaultWalledMemory(4GiB, 6GiB, microvm) = %d, want 4GiB unchanged", got)
	}
	if got := DefaultWalledMemory(4*gib, 100*mib, false); got != 4*gib {
		t.Errorf("DefaultWalledMemory(4GiB, 100MiB, process) = %d, want 4GiB unchanged for admission refusal", got)
	}
	if got := DefaultWalledMemory(4*gib, 0, false); got != 4*gib {
		t.Errorf("DefaultWalledMemory(4GiB, 0, process) = %d, want 4GiB unchanged", got)
	}
}

func TestNoRoomHint(t *testing.T) {
	const (
		mib      int64 = 1 << 20
		gib      int64 = 1 << 30
		hostACap int64 = 2979004416 // ~2.774 GiB on host-a
	)
	cases := []struct {
		name         string
		opts         NoRoomHintOptions
		wantContains []string
		wantAbsent   []string
	}{
		{
			name: "fork single zero started with room suggests --memory",
			opts: NoRoomHintOptions{
				Verb: "fork", Count: 1, Started: 0, Avail: 1305 * mib, Needed: 1536 * mib,
			},
			wantContains: []string{"Run fork with --memory 1.2G"},
			wantAbsent:   []string{"fewer copies"},
		},
		{
			name: "fork count=2 zero started with room fits both copies",
			opts: NoRoomHintOptions{
				Verb: "fork", Count: 2, Started: 0, Avail: 2 * gib, Needed: hostACap,
			},
			wantContains: []string{"Run fork with --memory 1G"},
			wantAbsent:   []string{"fewer copies"},
		},
		{
			name: "fork count=2 zero started with room for only one small copy",
			opts: NoRoomHintOptions{
				Verb: "fork", Count: 2, Started: 0, Avail: 400 * mib, Needed: 2 * gib,
			},
			wantContains: []string{"Run fork with --memory 400M and fewer copies"},
		},
		{
			name: "fork count=2 on host-a with running default-limit source has 0 room",
			opts: NoRoomHintOptions{
				Verb: "fork", Count: 2, Started: 0, Avail: 0, Needed: hostACap, SourceReclaimable: hostACap,
			},
			wantContains: []string{"stop the source session", "fork with --memory 1.3G"},
			wantAbsent:   []string{"fewer copies"},
		},
		{
			name: "fork single on host-a with running default-limit source has 0 room",
			opts: NoRoomHintOptions{
				Verb: "fork", Count: 1, Started: 0, Avail: 0, Needed: hostACap, SourceReclaimable: hostACap,
			},
			wantContains: []string{"stop the source session first"},
			wantAbsent:   []string{"fewer copies"},
		},
		{
			name: "fork count=8 huge Needed does not overflow int64 into stop-source-first hint",
			opts: NoRoomHintOptions{
				Verb: "fork", Count: 8, Started: 0, Avail: 0, Needed: 1 << 60, SourceReclaimable: 1 * gib,
			},
			wantContains: []string{"fork with --memory 1G"},
			wantAbsent:   []string{"stop the source session first"},
		},
		{
			name: "fork count=2 zero started with stopped source and 0 room",
			opts: NoRoomHintOptions{
				Verb: "fork", Count: 2, Started: 0, Avail: 0, Needed: hostACap,
			},
			wantContains: []string{"Stop a session you do not need."},
			wantAbsent:   []string{"fewer copies", "--memory"},
		},
		{
			name: "fork count=3 partial fit says fewer copies",
			opts: NoRoomHintOptions{
				Verb: "fork", Count: 3, Started: 2, Avail: 0, Needed: 1 * gib,
			},
			wantContains: []string{"fork with fewer copies"},
		},
		{
			name: "new count=3 zero started with room suggests --memory",
			opts: NoRoomHintOptions{
				Verb: "new", Count: 3, Started: 0, Avail: 1536 * mib, Needed: 2 * gib,
			},
			wantContains: []string{"Run new with --memory 512M"},
			wantAbsent:   []string{"fewer copies"},
		},
		{
			name: "new count=3 zero started with room for only one small copy",
			opts: NoRoomHintOptions{
				Verb: "new", Count: 3, Started: 0, Avail: 400 * mib, Needed: 2 * gib,
			},
			wantContains: []string{"Run new with --memory 400M and fewer copies"},
		},
		{
			name: "new count=3 zero started with 0 room does not suggest fewer copies",
			opts: NoRoomHintOptions{
				Verb: "new", Count: 3, Started: 0, Avail: 0, Needed: 2 * gib,
			},
			wantContains: []string{"Stop a session you do not need."},
			wantAbsent:   []string{"fewer copies", "--memory"},
		},
		{
			name: "new count=3 partial fit says fewer copies",
			opts: NoRoomHintOptions{
				Verb: "new", Count: 3, Started: 2, Avail: 0, Needed: 1 * gib,
			},
			wantContains: []string{"new with fewer copies"},
		},
		{
			name: "microvm single zero started subtracts VMM reserve",
			opts: NoRoomHintOptions{
				Verb: "fork", Count: 1, Started: 0, Avail: 1 * gib, Needed: 2 * gib, MicroVM: true,
			},
			wantContains: []string{"Run fork with --memory 892M"},
			wantAbsent:   []string{"fewer copies"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := NoRoomHint(tc.opts)
			if got == "" || !unicode.IsUpper([]rune(got)[0]) || !strings.HasSuffix(got, ".") {
				t.Errorf("NoRoomHint(%+v) = %q, want capitalised sentence ending with '.'", tc.opts, got)
			}
			for _, want := range tc.wantContains {
				if !strings.Contains(got, want) {
					t.Errorf("NoRoomHint(%+v) = %q, want substring %q", tc.opts, got, want)
				}
			}
			for _, bad := range tc.wantAbsent {
				if strings.Contains(strings.ToLower(got), strings.ToLower(bad)) {
					t.Errorf("NoRoomHint(%+v) = %q, must not contain %q", tc.opts, got, bad)
				}
			}
		})
	}
}
