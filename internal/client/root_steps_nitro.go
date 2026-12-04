package client

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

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

// nitroUdevLockedBlock wraps body in a POSIX subshell that refuses symlinks on
// rulesPath and its companion lock file, serialises concurrent editors using
// flock (falling back to an atomic mkdir lock where flock is unavailable), and
// cleans up any uncommitted temp file or mkdir lock on exit.
func nitroUdevLockedBlock(rulesPath, indent string, requireDir bool, body []string) string {
	var b strings.Builder
	w := func(line string) {
		b.WriteString(indent)
		b.WriteString(line)
		b.WriteByte('\n')
	}
	w("(")
	w("  _rules=" + SingleQuotePOSIX(rulesPath))
	w(`  _lock="${_rules}.lock"`)
	w(`  _tmp=""`)
	w(`  _lockdir=""`)
	w(`  _cleanup() { if [ -n "$_tmp" ]; then rm -f -- "$_tmp"; fi; if [ -n "$_lockdir" ]; then rmdir -- "$_lockdir" 2>/dev/null || true; fi; }`)
	w("  trap _cleanup EXIT")
	w("  trap 'exit 129' HUP")
	w("  trap 'exit 130' INT")
	w("  trap 'exit 143' TERM")
	w("  if [ -L \"$_rules\" ] || [ -L \"$_lock\" ]; then exit 1; fi")
	if requireDir {
		w(`  if [ ! -d "$(dirname "$_rules")" ]; then exit 0; fi`)
	}
	appendPOSIXLockAcquire(w, 9)
	w(`  if [ -L "$_rules" ]; then exit 1; fi`)
	for _, line := range body {
		w("  " + line)
	}
	b.WriteString(indent)
	b.WriteString(")")
	return b.String()
}

// appendPOSIXLockAcquire emits a POSIX flock acquisition on "$_lock" (30 s
// timeout) using file descriptor fd, with an atomic mkdir fallback
// ("${_lock}.d", stored in $_lockdir for trap cleanup) when flock is
// unavailable.
func appendPOSIXLockAcquire(w func(string), fd int) {
	w("  if command -v flock >/dev/null 2>&1; then")
	w(fmt.Sprintf(`    exec %d>"$_lock" || exit 1`, fd))
	w(fmt.Sprintf("    flock -w 30 %d || exit 1", fd))
	w("  else")
	w(`    _cand="${_lock}.d"`)
	w(`    if [ -L "$_cand" ]; then exit 1; fi`)
	w("    _i=0")
	w(`    while ! mkdir -- "$_cand" 2>/dev/null; do`)
	w(`      if [ -L "$_cand" ]; then exit 1; fi`)
	w("      _i=$((_i + 1))")
	w(`      if [ "$_i" -ge 300 ]; then exit 1; fi`)
	w("      sleep 0.1 2>/dev/null || sleep 1")
	w("    done")
	w(`    _lockdir="$_cand"`)
	w("  fi")
}

func buildNitroUdevStep(user string) RootStepItem {
	rulesPath := nitroUdevRulesPath()
	ruleLine := fmt.Sprintf(`KERNEL=="nitro_enclaves", RUN+="/usr/bin/setfacl -m u:%s:rw %s"`, user, wallpins.NitroDevicePath)
	qRule := SingleQuotePOSIX(ruleLine)

	// Per ADR 0049, preserve other users' and slot accounts' entries in the
	// shared udev rules file on both apply and undo, removing the file only
	// when no non-empty rule lines remain.
	applyCmd := nitroUdevLockedBlock(rulesPath, "", false, []string{
		`_tmp=$(mktemp "${_rules}.XXXXXX")`,
		fmt.Sprintf(`if [ -f "$_rules" ]; then _grc=0; grep -Fvx -- %s "$_rules" > "$_tmp" || _grc=$?; if [ "$_grc" -gt 1 ]; then exit "$_grc"; fi; else : > "$_tmp"; fi`, qRule),
		fmt.Sprintf(`printf '%%s\n' %s >> "$_tmp"`, qRule),
		`chown root:root "$_tmp" && chmod 0644 "$_tmp" && mv -f "$_tmp" "$_rules"`,
		`_tmp=""`,
		"udevadm control --reload-rules 2>/dev/null || true",
	})

	undoCmd := nitroUdevLockedBlock(rulesPath, "", false, []string{
		`if [ -f "$_rules" ]; then`,
		`  _tmp=$(mktemp "${_rules}.XXXXXX")`,
		fmt.Sprintf(`  _grc=0; grep -Fvx -- %s "$_rules" > "$_tmp" || _grc=$?; if [ "$_grc" -gt 1 ]; then exit "$_grc"; fi`, qRule),
		`  if grep -q '[^[:space:]]' "$_tmp"; then`,
		`    chown root:root "$_tmp" && chmod 0644 "$_tmp" && mv -f "$_tmp" "$_rules"`,
		`    _tmp=""`,
		"  else",
		`    rm -f -- "$_rules"`,
		"  fi",
		"fi",
		"udevadm control --reload-rules 2>/dev/null || true",
	})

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
