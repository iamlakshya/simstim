package launch

import (
	"fmt"

	"github.com/iamlakshya/simstim/internal/brand"
)

// SlotCount is the fixed number of slot system accounts created for separate
// sandbox accounts (isolation spec 14.4.6, 21.9, question 89, decision 0043).
const SlotCount = 16

// SlotAccountPrefix returns the account prefix for slot accounts (<brand>-s).
func SlotAccountPrefix() string { return brand.Name + "-s" }

// SlotAccountName returns the canonical slot account name for index 0..15
// (<brand>-s00 .. <brand>-s15).
func SlotAccountName(index int) string {
	return fmt.Sprintf("%s%02d", SlotAccountPrefix(), index)
}

// SlotStateBaseDir returns the root-owned state directory for separate
// accounts (/var/lib/<brand>).
func SlotStateBaseDir() string { return "/var/lib/" + brand.Name }

// SlotStoreDir returns the root-owned runtime store root (/var/lib/<brand>/store).
func SlotStoreDir() string { return SlotStateBaseDir() + "/store" }

// SlotStoreSHA256Dir returns the read-only content-addressed store directory
// (/var/lib/<brand>/store/sha256).
func SlotStoreSHA256Dir() string { return SlotStoreDir() + "/sha256" }

// SlotStoreIncomingDir returns the root-only staging directory for op `store`
// (/var/lib/<brand>/store/incoming).
func SlotStoreIncomingDir() string { return SlotStoreDir() + "/incoming" }

// SlotLocksDir returns the root-owned slot lock directory (/var/lib/<brand>/slots).
func SlotLocksDir() string { return SlotStateBaseDir() + "/slots" }

// SlotSessionsDir returns the root-owned session ownership directory
// (/var/lib/<brand>/sessions).
func SlotSessionsDir() string { return SlotStateBaseDir() + "/sessions" }

// SlotVMsDir returns the per-sandbox VM disk/socket parent directory
// (/var/lib/<brand>/vms).
func SlotVMsDir() string { return SlotStateBaseDir() + "/vms" }
