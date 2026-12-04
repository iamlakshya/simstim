package host

import (
	"fmt"
	"time"
)

type admitFootprintEntry struct {
	reserved      int64
	sandbox       int
	nitroCPUs     int
	nitroSlots    int64
	nitroActive   int64
	nitroStarting int64
}

// admitFootprintIndex caches host-wide admission totals across sequential
// starts during Restore under place.lock so restoring N primaries stays O(N)
// instead of rescanning every manifest per primary.
type admitFootprintIndex struct {
	initialized bool
	boot        string
	scanErr     error
	reserved    int64
	sandboxes   int
	nitro       nitroFootprint
	entries     map[string]admitFootprintEntry
	scans       int
}

func (idx *admitFootprintIndex) initLocked(boot string, now time.Time) {
	if idx == nil || idx.initialized {
		return
	}
	idx.initialized = true
	idx.boot = boot
	idx.entries = make(map[string]admitFootprintEntry)
	idx.scans++
	manifests, scanErr := scanSessionManifests("")
	idx.scanErr = scanErr
	for _, other := range manifests {
		idx.setEntry(other.ID, computeAdmitEntry(other, boot, now))
	}
}

func computeAdmitEntry(other *Manifest, boot string, now time.Time) admitFootprintEntry {
	if other == nil || !countsTowardAdmission(other, boot, now) {
		return admitFootprintEntry{}
	}
	var e admitFootprintEntry
	if isWalled(other) {
		e.sandbox = 1
		if mem := sandboxDeclaredMemory(other); mem > 0 {
			e.reserved = mem
		}
	} else {
		e.reserved = memoryCurrent(other.Run.Unit)
	}
	if isNitro(other) {
		e.nitroCPUs = nitroManifestCPUs(other)
		e.nitroSlots = nitroManifestSlots(other)
		if mem := sandboxDeclaredMemory(other); mem > 0 {
			e.nitroActive = mem
			if other.Status.State == StateStarting && (other.Run.Unit == "" || !unitCgroupExists(other.Run.Unit)) {
				e.nitroStarting = mem
			}
		}
	}
	return e
}

func (idx *admitFootprintIndex) setEntry(id string, e admitFootprintEntry) {
	if idx == nil || !idx.initialized {
		return
	}
	if old, ok := idx.entries[id]; ok {
		idx.reserved -= old.reserved
		idx.sandboxes -= old.sandbox
		idx.nitro.usedCPUs -= old.nitroCPUs
		idx.nitro.usedSlots -= old.nitroSlots
		idx.nitro.activeBytes -= old.nitroActive
		idx.nitro.startingBytes -= old.nitroStarting
		delete(idx.entries, id)
	}
	if e == (admitFootprintEntry{}) {
		return
	}
	idx.entries[id] = e
	idx.reserved += e.reserved
	idx.sandboxes += e.sandbox
	idx.nitro.usedCPUs += e.nitroCPUs
	idx.nitro.usedSlots += e.nitroSlots
	idx.nitro.activeBytes += e.nitroActive
	idx.nitro.startingBytes += e.nitroStarting
}

func (idx *admitFootprintIndex) totalsExcluding(excludeID string) (reserved int64, sandboxes int, err error) {
	reserved = idx.reserved
	sandboxes = idx.sandboxes
	if old, ok := idx.entries[excludeID]; ok {
		reserved -= old.reserved
		sandboxes -= old.sandbox
	}
	return reserved, sandboxes, idx.scanErr
}

func (idx *admitFootprintIndex) nitroExcluding(excludeID string) (nitroFootprint, error) {
	if idx.scanErr != nil {
		return nitroFootprint{}, fmt.Errorf("nitro admission: %w", idx.scanErr)
	}
	fp := idx.nitro
	if old, ok := idx.entries[excludeID]; ok {
		fp.usedCPUs -= old.nitroCPUs
		fp.usedSlots -= old.nitroSlots
		fp.activeBytes -= old.nitroActive
		fp.startingBytes -= old.nitroStarting
	}
	return fp, nil
}

func (idx *admitFootprintIndex) recordManifest(m *Manifest, now time.Time) {
	if idx == nil || !idx.initialized || m == nil {
		return
	}
	idx.setEntry(m.ID, computeAdmitEntry(m, idx.boot, now))
}

func (idx *admitFootprintIndex) drop(id string) {
	if idx == nil || !idx.initialized {
		return
	}
	idx.setEntry(id, admitFootprintEntry{})
}
