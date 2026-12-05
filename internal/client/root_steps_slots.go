package client

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

func slotSuffixList(count int) string {
	parts := make([]string, count)
	for i := range count {
		parts[i] = fmt.Sprintf("%02d", i)
	}
	return strings.Join(parts, " ")
}

// SlotsRootStep constructs the optional `slots` root step of isolation spec
// 14.4.6 and 21.9 (H18): creates system slot accounts (<brand>-s00..sNN),
// adds them to kvm (and grants Nitro Enclaves ACL/udev access where
// /dev/nitro_enclaves exists), and creates the root-owned runtime store and
// slot/session/vm directories under /var/lib/<brand>. Its undo removes slot
// accounts, Nitro slot grants and the store only when no other users' launcher
// sudoers drop-ins remain.
func SlotsRootStep(user string) (RootStepItem, error) {
	if !validRootStepUser(user) {
		return RootStepItem{}, fmt.Errorf("refused invalid root-step username %q", user)
	}

	prefix := launch.SlotAccountPrefix()
	baseDir := launch.SlotStateBaseDir()
	storeDir := launch.SlotStoreDir()
	shaDir := launch.SlotStoreSHA256Dir()
	incomingDir := launch.SlotStoreIncomingDir()
	slotsDir := launch.SlotLocksDir()
	sessionsDir := launch.SlotSessionsDir()
	vmsDir := launch.SlotVMsDir()

	nitroDev := wallpins.NitroDevicePath
	nitroRules := nitroUdevRulesPath()
	sudoersGlobPrefix := "/etc/sudoers.d/" + brand.Name + "-"

	qPrefix := SingleQuotePOSIX(prefix)
	qBase := SingleQuotePOSIX(baseDir)
	qStore := SingleQuotePOSIX(storeDir)
	qSHA := SingleQuotePOSIX(shaDir)
	qIncoming := SingleQuotePOSIX(incomingDir)
	qSlots := SingleQuotePOSIX(slotsDir)
	qSessions := SingleQuotePOSIX(sessionsDir)
	qVMs := SingleQuotePOSIX(vmsDir)
	qNitroDev := SingleQuotePOSIX(nitroDev)

	slotNums := slotSuffixList(launch.SlotCount)

	var cmd strings.Builder
	for _, dir := range []string{qBase, qStore, qSHA, qIncoming, qSlots, qSessions, qVMs} {
		fmt.Fprintf(&cmd, "if [ -L %s ]; then exit 1; fi\n", dir)
	}
	fmt.Fprintf(&cmd, "install -d -m 0755 -o root -g root %s %s %s %s %s %s\n", qBase, qStore, qSHA, qSlots, qSessions, qVMs)
	fmt.Fprintf(&cmd, "install -d -m 0700 -o root -g root %s\n", qIncoming)
	fmt.Fprintf(&cmd, "for _n in %s; do\n", slotNums)
	fmt.Fprintf(&cmd, "  _acct=%s\"$_n\"\n", qPrefix)
	cmd.WriteString("  if ! id -u \"$_acct\" >/dev/null 2>&1; then\n")
	cmd.WriteString("    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin \"$_acct\"\n")
	cmd.WriteString("  fi\n")
	cmd.WriteString("  if getent group kvm >/dev/null 2>&1; then\n")
	cmd.WriteString("    usermod -aG kvm \"$_acct\"\n")
	cmd.WriteString("  fi\n")
	cmd.WriteString("done\n")
	fmt.Fprintf(&cmd, "if [ -e %s ] && command -v setfacl >/dev/null 2>&1; then\n", qNitroDev)
	fmt.Fprintf(&cmd, "  for _n in %s; do\n", slotNums)
	fmt.Fprintf(&cmd, "    setfacl -m \"u:%s${_n}:rw\" %s\n", prefix, qNitroDev)
	cmd.WriteString("  done\n")
	cmd.WriteString(nitroUdevLockedBlock(nitroRules, "  ", true, []string{
		`_tmp=$(mktemp "${_rules}.XXXXXX")`,
		`if [ -f "$_rules" ]; then cp "$_rules" "$_tmp"; else : > "$_tmp"; fi`,
		fmt.Sprintf("for _n in %s; do", slotNums),
		fmt.Sprintf(`  _rule='KERNEL=="nitro_enclaves", RUN+="/usr/bin/setfacl -m u:%s'"$_n"':rw %s"'`, prefix, nitroDev),
		`  if ! grep -Fxq -- "$_rule" "$_tmp"; then printf '%s\n' "$_rule" >> "$_tmp"; fi`,
		"done",
		`chown root:root "$_tmp" && chmod 0644 "$_tmp" && mv -f "$_tmp" "$_rules"`,
		`_tmp=""`,
		"udevadm control --reload-rules 2>/dev/null || true",
	}))
	cmd.WriteString("\nfi")

	var undo strings.Builder
	undo.WriteString("_keep_slots=0\n")
	fmt.Fprintf(&undo, "for _f in %s*; do if [ -e \"$_f\" ] || [ -L \"$_f\" ]; then _keep_slots=1; break; fi; done\n", SingleQuotePOSIX(sudoersGlobPrefix))
	undo.WriteString("if [ \"$_keep_slots\" -eq 0 ]; then\n")
	fmt.Fprintf(&undo, "  if [ -e %s ] && command -v setfacl >/dev/null 2>&1; then\n", qNitroDev)
	fmt.Fprintf(&undo, "    for _n in %s; do\n", slotNums)
	fmt.Fprintf(&undo, "      setfacl -x \"u:%s${_n}\" %s 2>/dev/null || true\n", prefix, qNitroDev)
	undo.WriteString("    done\n")
	undo.WriteString("  fi\n")
	undo.WriteString(nitroUdevLockedBlock(nitroRules, "  ", true, []string{
		`if [ -f "$_rules" ]; then`,
		`  _tmp=$(mktemp "${_rules}.XXXXXX")`,
		fmt.Sprintf(`  _grc=0; grep -Ev 'RUN\+="/usr/bin/setfacl -m u:%s[0-9][0-9]*:rw ' "$_rules" > "$_tmp" || _grc=$?; if [ "$_grc" -gt 1 ]; then exit "$_grc"; fi`, prefix),
		`  if grep -q '[^[:space:]]' "$_tmp"; then`,
		`    chown root:root "$_tmp" && chmod 0644 "$_tmp" && mv -f "$_tmp" "$_rules"`,
		`    _tmp=""`,
		"  else",
		`    rm -f -- "$_rules"`,
		"  fi",
		"  udevadm control --reload-rules 2>/dev/null || true",
		"fi",
	}))
	undo.WriteString("\n")
	undo.WriteString("  _slots_rc=0\n")
	fmt.Fprintf(&undo, "  for _n in %s; do\n", slotNums)
	fmt.Fprintf(&undo, "    _acct=%s\"$_n\"\n", qPrefix)
	undo.WriteString("    if id -u \"$_acct\" >/dev/null 2>&1; then\n")
	undo.WriteString("      if ! userdel \"$_acct\"; then _slots_rc=1; continue; fi\n")
	undo.WriteString("    fi\n")
	undo.WriteString("    if getent group \"$_acct\" >/dev/null 2>&1; then\n")
	undo.WriteString("      if ! groupdel \"$_acct\"; then _slots_rc=1; fi\n")
	undo.WriteString("    fi\n")
	undo.WriteString("  done\n")
	undo.WriteString("  if [ \"$_slots_rc\" -ne 0 ]; then exit \"$_slots_rc\"; fi\n")
	fmt.Fprintf(&undo, "  rm -rf -- %s %s %s %s\n", qStore, qSlots, qSessions, qVMs)
	undo.WriteString("fi")

	lockDir := launcherLockDir()
	lockPath := launcherLockPath()

	return RootStepItem{
		ID:          "slots",
		Command:     launcherLockedBlock(lockDir, lockPath, strings.Split(cmd.String(), "\n")),
		Why:         fmt.Sprintf("create %d slot system accounts (%s00..%s%02d) and the root-owned runtime store.", launch.SlotCount, prefix, prefix, launch.SlotCount-1),
		Undo:        launcherLockedBlock(lockDir, lockPath, strings.Split(undo.String(), "\n")),
		MachineWide: true,
	}, nil
}
