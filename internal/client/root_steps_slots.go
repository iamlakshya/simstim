package client

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// SlotsRootStep constructs the optional `slots` root step of isolation spec
// 14.4.6 and 21.9 (H18): creates 16 system slot accounts (<brand>-s00..s15),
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
	qNitroRules := SingleQuotePOSIX(nitroRules)
	qNitroRulesNew := SingleQuotePOSIX(nitroRules + ".new")

	slotNums := "00 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15"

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
	fmt.Fprintf(&cmd, "  if [ -f %s ] && [ ! -L %s ]; then\n", qNitroRules, qNitroRules)
	fmt.Fprintf(&cmd, "    rm -f -- %s\n", qNitroRulesNew)
	fmt.Fprintf(&cmd, "    cp %s %s\n", qNitroRules, qNitroRulesNew)
	fmt.Fprintf(&cmd, "    for _n in %s; do\n", slotNums)
	fmt.Fprintf(&cmd, "      _rule='KERNEL==\"nitro_enclaves\", RUN+=\"/usr/bin/setfacl -m u:%s'\"$_n\"':rw %s\"'\n", prefix, nitroDev)
	fmt.Fprintf(&cmd, "      if ! grep -Fxq -- \"$_rule\" %s; then printf '%%s\\n' \"$_rule\" >> %s; fi\n", qNitroRulesNew, qNitroRulesNew)
	cmd.WriteString("    done\n")
	fmt.Fprintf(&cmd, "    chown root:root %s\n", qNitroRulesNew)
	fmt.Fprintf(&cmd, "    chmod 0644 %s\n", qNitroRulesNew)
	fmt.Fprintf(&cmd, "    mv -f %s %s\n", qNitroRulesNew, qNitroRules)
	cmd.WriteString("    udevadm control --reload-rules 2>/dev/null || true\n")
	cmd.WriteString("  fi\n")
	cmd.WriteString("fi")

	var undo strings.Builder
	undo.WriteString("_keep_slots=0\n")
	fmt.Fprintf(&undo, "for _f in %s*; do if [ -e \"$_f\" ] || [ -L \"$_f\" ]; then _keep_slots=1; break; fi; done\n", SingleQuotePOSIX(sudoersGlobPrefix))
	undo.WriteString("if [ \"$_keep_slots\" -eq 0 ]; then\n")
	fmt.Fprintf(&undo, "  if [ -e %s ] && command -v setfacl >/dev/null 2>&1; then\n", qNitroDev)
	fmt.Fprintf(&undo, "    for _n in %s; do\n", slotNums)
	fmt.Fprintf(&undo, "      setfacl -x \"u:%s${_n}\" %s 2>/dev/null || true\n", prefix, qNitroDev)
	undo.WriteString("    done\n")
	undo.WriteString("  fi\n")
	fmt.Fprintf(&undo, "  if [ -f %s ] && [ ! -L %s ]; then\n", qNitroRules, qNitroRules)
	fmt.Fprintf(&undo, "    rm -f -- %s\n", qNitroRulesNew)
	fmt.Fprintf(&undo, "    grep -Ev 'RUN\\+=\"/usr/bin/setfacl -m u:%s[0-9][0-9]:rw ' %s > %s || true\n", prefix, qNitroRules, qNitroRulesNew)
	fmt.Fprintf(&undo, "    if grep -q '[^[:space:]]' %s; then\n", qNitroRulesNew)
	fmt.Fprintf(&undo, "      chown root:root %s\n", qNitroRulesNew)
	fmt.Fprintf(&undo, "      chmod 0644 %s\n", qNitroRulesNew)
	fmt.Fprintf(&undo, "      mv -f %s %s\n", qNitroRulesNew, qNitroRules)
	undo.WriteString("    else\n")
	fmt.Fprintf(&undo, "      rm -f -- %s %s\n", qNitroRulesNew, qNitroRules)
	undo.WriteString("    fi\n")
	undo.WriteString("    udevadm control --reload-rules 2>/dev/null || true\n")
	undo.WriteString("  fi\n")
	fmt.Fprintf(&undo, "  for _n in %s; do\n", slotNums)
	fmt.Fprintf(&undo, "    _acct=%s\"$_n\"\n", qPrefix)
	undo.WriteString("    if id -u \"$_acct\" >/dev/null 2>&1; then userdel \"$_acct\" 2>/dev/null || true; fi\n")
	undo.WriteString("    if getent group \"$_acct\" >/dev/null 2>&1; then groupdel \"$_acct\" 2>/dev/null || true; fi\n")
	undo.WriteString("  done\n")
	fmt.Fprintf(&undo, "  rm -rf -- %s %s %s %s\n", qStore, qSlots, qSessions, qVMs)
	undo.WriteString("fi")

	return RootStepItem{
		ID:          "slots",
		Command:     cmd.String(),
		Why:         fmt.Sprintf("create %d slot system accounts (%s00..%s%02d) and the root-owned runtime store.", launch.SlotCount, prefix, prefix, launch.SlotCount-1),
		Undo:        undo.String(),
		MachineWide: true,
	}, nil
}
