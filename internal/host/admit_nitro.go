package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

type nitroAdmitState struct {
	HostCPUs int
	Sysfs    nitro.SysfsInfo
}

// readNitroAdmitState reads the live parent vCPU count and Nitro sysfs pool
// counters during admission. Tests override it to exercise Nitro no_room
// limits deterministically without /sys/class/misc/nitro_enclaves.
var readNitroAdmitState = func() nitroAdmitState {
	return nitroAdmitState{
		HostCPUs: runtime.NumCPU(),
		Sysfs:    nitro.ReadSysfs(wallpins.NitroSysfsDir),
	}
}

func isNitro(m *Manifest) bool {
	return m != nil && m.Wall != nil && m.Wall.Driver == nitro.DriverName
}

func nitroManifestCPUs(m *Manifest) int {
	if m != nil && m.Limits.CPUs > 0 {
		return m.Limits.CPUs
	}
	return 2
}

func nitroManifestSlots(m *Manifest) int64 {
	if m == nil {
		return int64(wallpins.NitroDefaultSandboxPCIeSlots)
	}
	drives := 2 // tools + session disk
	if m.Image != nil {
		drives++
	}
	if m.Agents != "" {
		drives++
	}
	return int64(nitro.PCIeSlotsNeeded(drives))
}

type nitroFootprint struct {
	usedCPUs      int
	usedSlots     int64
	activeBytes   int64
	startingBytes int64
}

func reservedNitroFootprint(boot, excludeID string, now time.Time) (nitroFootprint, error) {
	var fp nitroFootprint
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fp, nil
		}
		return nitroFootprint{}, fmt.Errorf("read sessions directory for Nitro admission: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || e.Name() == excludeID {
			continue
		}
		other, err := LoadManifest(e.Name())
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nitroFootprint{}, fmt.Errorf("read session %s manifest for Nitro admission: %w", e.Name(), err)
		}
		if !isNitro(other) || !countsTowardAdmission(other, boot, now) {
			continue
		}
		fp.usedCPUs += nitroManifestCPUs(other)
		fp.usedSlots += nitroManifestSlots(other)
		mem := sandboxDeclaredMemory(other)
		if mem > 0 {
			fp.activeBytes += mem
			if other.Status.State == StateStarting && (other.Run.Unit == "" || !unitCgroupExists(other.Run.Unit)) {
				fp.startingBytes += mem
			}
		}
	}
	return fp, nil
}

// checkNitroAdmission enforces the three AWS Nitro Sandboxes admission limits
// under place.lock (isolation spec 14.10.3):
//  1. Total vCPUs across Nitro sandboxes must not exceed 5x the instance vCPUs.
//  2. The PCIe slot budget must fit the sandbox's devices.
//  3. Guest memory plus VMM overhead must fit in the Nitro memory pool's free
//     bytes (Nitro donates memory whole with no balloon).
func checkNitroAdmission(m *Manifest, boot string, now time.Time, needed int64) error {
	if !isNitro(m) {
		return nil
	}
	st := readNitroAdmitState()
	fp, err := reservedNitroFootprint(boot, m.ID, now)
	if err != nil {
		return UserError("host_unreadable",
			fmt.Sprintf("could not check existing Nitro sandboxes before admitting %s: %v", m.ID, err),
			fmt.Sprintf("Inspect %s on the host and run %s doctor.", paths.SessionsDir(), brand.Name))
	}

	if err := checkNitroVCPUBudget(m, st.HostCPUs, fp.usedCPUs); err != nil {
		return err
	}
	if err := checkNitroSlotBudget(m, st.Sysfs, fp.usedSlots); err != nil {
		return err
	}
	return checkNitroPoolMemory(m, st.Sysfs, fp, needed)
}

func checkNitroVCPUBudget(m *Manifest, hostCPUs, usedCPUs int) error {
	if hostCPUs <= 0 {
		return nil
	}
	budget := hostCPUs * wallpins.NitroVCPUMultiplier
	want := nitroManifestCPUs(m)
	if usedCPUs+want <= budget {
		return nil
	}
	avail := max(budget-usedCPUs, 0)
	e := UserError(api.CodeNoRoom,
		fmt.Sprintf("Nitro vCPU budget has %d of %d vCPUs left (%dx %d host vCPUs), and %s needs %d",
			avail, budget, wallpins.NitroVCPUMultiplier, hostCPUs, m.Name, want),
		"Stop another Nitro sandbox or lower --cpus.")
	e.Data, _ = json.Marshal(api.NoRoomData{MicroVM: true})
	return e
}

func checkNitroSlotBudget(m *Manifest, sysfs nitro.SysfsInfo, manifestSlots int64) error {
	if !sysfs.HasPCIeSlots || sysfs.PCIeSlots <= 0 {
		return nil
	}
	used := max(sysfs.PCIeSlotsUsed, manifestSlots)
	want := nitroManifestSlots(m)
	if used+want <= sysfs.PCIeSlots {
		return nil
	}
	avail := max(sysfs.PCIeSlots-used, 0)
	targetSlots := used + want
	if rem := targetSlots % 8; rem != 0 {
		targetSlots += 8 - rem
	}
	e := UserError(api.CodeNoRoom,
		fmt.Sprintf("Nitro PCIe slot budget has %d of %d slots left, and %s needs %d",
			avail, sysfs.PCIeSlots, m.Name, want),
		fmt.Sprintf("Stop another Nitro sandbox, or raise the slot budget with %s host add <host> --nitro-slots %d.", brand.Name, targetSlots))
	e.Data, _ = json.Marshal(api.NoRoomData{MicroVM: true})
	return e
}

func checkNitroPoolMemory(m *Manifest, sysfs nitro.SysfsInfo, fp nitroFootprint, needed int64) error {
	if !sysfs.HasMemPool || (sysfs.MemPoolBytes <= 0 && sysfs.MemPoolFreeBytes <= 0) || needed <= 0 {
		return nil
	}
	avail := sysfs.MemPoolFreeBytes - fp.startingBytes
	if sysfs.MemPoolBytes > 0 {
		if byTotal := sysfs.MemPoolBytes - fp.activeBytes; byTotal < avail {
			avail = byTotal
		}
	}
	avail = max(avail, 0)
	if needed <= avail {
		return nil
	}
	e := UserError(api.CodeNoRoom,
		fmt.Sprintf("the Nitro memory pool has %s free, and %s needs %s (memory plus VMM overhead, donated whole with no balloon)",
			gibText(avail), m.Name, gibText(needed)),
		"Stop another Nitro sandbox, lower --memory, or raise nitro_enclaves.memory_mb on the parent instance.")
	e.Data, _ = json.Marshal(api.NoRoomData{
		Avail:   avail,
		Needed:  needed,
		MicroVM: true,
	})
	return e
}
