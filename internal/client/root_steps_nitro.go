package client

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// RootStepOptions carries optional user-requested root-step inputs such as
// `host add --nitro-slots <n>` (isolation spec 14.3, 14.4.2, 14.4.3).
type RootStepOptions struct {
	NitroSlots int
}

const nitroSlotsJournalName = "nitro-slots.json"

func nitroUdevRulesPath() string {
	return "/etc/udev/rules.d/50-" + brand.Name + "-nitro.rules"
}

func nitroSlotsJournalPath(user string) string {
	return "/var/lib/" + brand.Name + "/root-steps/" + user + "/" + nitroSlotsJournalName
}

// BuildNitroSlotsStep builds the machine-wide `nitro-slots` root step and its
// ADR 0049 undo command. It refuses non-positive slot counts and invalid users
// (isolation spec 14.4.3, decision 0049).
func BuildNitroSlotsStep(user string, wantSlots int) (RootStepItem, error) {
	if !validRootStepUser(user) {
		return RootStepItem{}, fmt.Errorf("refused invalid root-step username %q. Try: use a non-root Linux username", user)
	}
	if wantSlots <= 0 {
		return RootStepItem{}, fmt.Errorf("nitro-slots requires a whole number above 0, got %d. Try: pass --nitro-slots 16", wantSlots)
	}
	slotsFile := wallpins.NitroSysfsDir + "/pcie_slots"
	journalPath := nitroSlotsJournalPath(user)
	qSlots := SingleQuotePOSIX(slotsFile)
	qJournal := SingleQuotePOSIX(journalPath)
	qJournalNew := SingleQuotePOSIX(journalPath + ".new")

	applyCmd := strings.Join([]string{
		"_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)",
		fmt.Sprintf("_cur=$(awk 'NR==1 {print $1}' %s 2>/dev/null || echo 0)", qSlots),
		"_orig=\"$_cur\"",
		fmt.Sprintf("if [ -f %s ] && grep -Fq \"\\\"boot_id\\\":\\\"$_boot\\\"\" %s; then _prev=$(sed -n 's/.*\"original\":\\([0-9][0-9]*\\).*/\\1/p' %s); [ -n \"$_prev\" ] && _orig=\"$_prev\"; fi", qJournal, qJournal, qJournal),
		fmt.Sprintf("if [ \"${_cur:-0}\" -lt %d ]; then printf '%d\\n' > %s; fi", wantSlots, wantSlots, qSlots),
		fmt.Sprintf("printf '{\"original\":%%s,\"applied\":%d,\"boot_id\":\"%%s\"}\\n' \"${_orig:-0}\" \"$_boot\" > %s", wantSlots, qJournalNew),
		fmt.Sprintf("chown root:root %s && chmod 0644 %s && mv -f %s %s", qJournalNew, qJournalNew, qJournalNew, qJournal),
	}, "\n")

	// Per ADR 0049, the kernel rejects lowering pcie_slots because each extra
	// group of 8 slots donates 128 MiB until reboot. Never write a smaller
	// count or reboot: on the same boot keep the journal and report the
	// retained donation; after an independent reboot remove the journal only.
	undoCmd := strings.Join([]string{
		fmt.Sprintf("if [ -f %s ]; then", qJournal),
		"  _boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)",
		fmt.Sprintf("  if grep -Fq \"\\\"boot_id\\\":\\\"$_boot\\\"\" %s; then", qJournal),
		fmt.Sprintf("    echo 'nitro-slots: donated PCIe slot memory (%d MiB per 8 extra slots) stays allocated until the parent instance reboots; keeping %s'", wallpins.NitroSlotDonationMiBPer8, journalPath),
		"  else",
		"    rm -f -- " + qJournal,
		"  fi",
		"fi",
	}, "\n")

	return RootStepItem{
		ID:          "nitro-slots",
		Command:     applyCmd,
		Why:         fmt.Sprintf("raise Nitro PCIe slot budget to %d (donates %d MiB per 8 extra slots to the Nitro System until the parent reboots)", wantSlots, wallpins.NitroSlotDonationMiBPer8),
		Undo:        undoCmd,
		MachineWide: true,
	}, nil
}

func planNitroRootSteps(p api.CapProbe, user string, applied map[string]bool, now, afterWithRT string, nitroSlots int) (steps []RootStepItem, unlocked string) {
	unlocked = now
	if p.Nitro == nil || !p.Nitro.Present {
		return nil, unlocked
	}
	if nitroUnlocksMicroVM(p, afterWithRT) && p.HasSetfacl {
		unlocked = api.LevelMicroVM
		if !applied["nitro-acl"] {
			steps = append(steps, RootStepItem{
				ID:      "nitro-acl",
				Command: fmt.Sprintf("setfacl -m u:%s:rw %s", user, wallpins.NitroDevicePath),
				Why:     "open /dev/nitro_enclaves now for Nitro Sandboxes",
				Undo:    fmt.Sprintf("setfacl -x u:%s %s", user, wallpins.NitroDevicePath),
			})
		}
		if !applied["nitro-udev"] {
			steps = append(steps, buildNitroUdevStep(user))
		}
	}
	if nitroSlots > 0 {
		curSlots := p.Nitro.Pools["pcie_slots"]
		if curSlots < int64(nitroSlots) {
			if st, err := BuildNitroSlotsStep(user, nitroSlots); err == nil {
				steps = append(steps, st)
			}
		}
	}
	return steps, unlocked
}

func buildNitroUdevStep(user string) RootStepItem {
	rulesPath := nitroUdevRulesPath()
	ruleLine := fmt.Sprintf(`KERNEL=="nitro_enclaves", RUN+="/usr/bin/setfacl -m u:%s:rw %s"`, user, wallpins.NitroDevicePath)
	qRule := SingleQuotePOSIX(ruleLine)
	qRules := SingleQuotePOSIX(rulesPath)
	qRulesNew := SingleQuotePOSIX(rulesPath + ".new")

	// Per ADR 0049, preserve other users' and slot accounts' entries in the
	// shared udev rules file on both apply and undo, removing the file only
	// when no non-empty rule lines remain.
	applyCmd := strings.Join([]string{
		fmt.Sprintf("if [ -f %s ]; then grep -Fvx -- %s %s > %s || true; else : > %s; fi", qRules, qRule, qRules, qRulesNew, qRulesNew),
		fmt.Sprintf("printf '%%s\\n' %s >> %s", qRule, qRulesNew),
		fmt.Sprintf("chown root:root %s && chmod 0644 %s && mv -f %s %s", qRulesNew, qRulesNew, qRulesNew, qRules),
		"udevadm control --reload-rules 2>/dev/null || true",
	}, "\n")

	undoCmd := strings.Join([]string{
		fmt.Sprintf("if [ -f %s ]; then", qRules),
		fmt.Sprintf("  grep -Fvx -- %s %s > %s || true", qRule, qRules, qRulesNew),
		fmt.Sprintf("  if grep -q '[^[:space:]]' %s; then", qRulesNew),
		fmt.Sprintf("    chown root:root %s && chmod 0644 %s && mv -f %s %s", qRulesNew, qRulesNew, qRulesNew, qRules),
		"  else",
		fmt.Sprintf("    rm -f -- %s %s", qRulesNew, qRules),
		"  fi",
		"fi",
		"udevadm control --reload-rules 2>/dev/null || true",
	}, "\n")

	return RootStepItem{
		ID:      "nitro-udev",
		Command: applyCmd,
		Why:     "keep /dev/nitro_enclaves access after a reboot",
		Undo:    undoCmd,
	}
}

func nitroUnlocksMicroVM(p api.CapProbe, afterRoot string) bool {
	if p.Nitro == nil || !p.Nitro.Present || p.Nitro.Usable {
		return false
	}
	if afterRoot == api.LevelMicroVM {
		return true
	}
	for _, w := range p.Walls {
		if w.Driver == wallpins.NitroDriverName && w.Level == api.LevelMicroVM && !w.OK &&
			w.Facts["nitro_present"] == "true" && w.Facts["nitro_usable"] == "false" {
			return true
		}
	}
	return false
}
