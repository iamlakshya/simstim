package client

import (
	"fmt"
	"path"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/apparmor"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply/digest"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// RootStepOptions selects optional root-step phases beyond the default probe
// recommendations (isolation spec 14.3, 14.4.2, 14.4.6, decisions 0049, 0043).
type RootStepOptions struct {
	// NitroSlots requests raising the Nitro PCIe slot budget (`--nitro-slots`).
	NitroSlots int
	// SeparateAccounts includes the optional root-owned slot launcher step
	// (`launcher`, spec 14.4.6 / H17).
	SeparateAccounts bool
	// LauncherSource is an optional absolute path to a staged slot launcher
	// binary on the host. When empty, the script copies from the existing
	// install path into a fresh root-owned temp inode before verifying
	// LauncherSHA256.
	LauncherSource string
	// LauncherSHA256 is the required 64-char lowercase SHA-256 hex digest of
	// the slot launcher binary from the release manifest.
	LauncherSHA256 string
}

// allowedRootStepID reports whether id is an explicitly permitted root step ID
// (isolation spec 14.4.2, 14.4.3 and 14.4.6). Unknown IDs are refused.
func allowedRootStepID(id string) bool {
	switch id {
	case "kvm-acl", "kvm-group", "linger", "delegate-io", "subuid",
		"userns-apparmor", "runsc-apparmor", "io-uring-off", "vsock-modules",
		"nitro-acl", "nitro-udev", "nitro-slots",
		"launcher", "slots":
		return true
	default:
		return false
	}
}

// LauncherSudoersPath returns the per-user sudoers drop-in path for the
// optional root-owned slot launcher (isolation spec 14.4.6).
func LauncherSudoersPath(user string) string {
	return "/etc/sudoers.d/" + brand.Name + "-" + user
}

// LauncherSudoersLine returns the exact argument-less sudoers rule for user
// (isolation spec 14.4.6): `<user> ALL=(root) NOPASSWD: <installPath> ""`.
func LauncherSudoersLine(user string) string {
	return fmt.Sprintf(`%s ALL=(root) NOPASSWD: %s ""`, user, launch.InstallPath())
}

func isLauncherTxStep(id string) bool {
	return id == "slots" || id == "launcher"
}

func formatLauncherTxUndo(steps []RootStepItem) string {
	txBody := []string{"_tx_rc=0"}
	for i := len(steps) - 1; i >= 0; i-- {
		st := steps[i]
		if strings.TrimSpace(st.Undo) == "" {
			continue
		}
		txBody = append(txBody, "# undo "+st.ID, "(", "set -e")
		txBody = append(txBody, strings.Split(st.Undo, "\n")...)
		txBody = append(txBody, ")", `[ "$?" -eq 0 ] || _tx_rc=1`)
	}
	txBody = append(txBody, `exit "$_tx_rc"`)
	return launcherLockedBlock(launcherLockDir(), launcherLockPath(), txBody)
}

func launcherLockDir() string  { return "/var/lib/" + brand.Name }
func launcherLockPath() string { return launcherLockDir() + "/launcher.lock" }

// LauncherRootStep constructs the `launcher` root step of isolation spec 14.4.6:
// copies the static slot launcher into a fresh root-owned 0600 temp inode inside
// /usr/local/libexec/<brand>, verifies its SHA-256 there (eliminating source-path
// TOCTOU and open-fd overwrites), atomically moves it to
// /usr/local/libexec/<brand>/launch (0755 root:root), and installs one
// argument-less sudoers line checked with visudo -cf. Its undo removes this
// user's sudoers line first and removes the shared binary only when no other
// users' sudoers drop-ins remain.
func LauncherRootStep(user, sourcePath, sha256Hex string) (RootStepItem, error) {
	if !validRootStepUser(user) {
		return RootStepItem{}, fmt.Errorf("refused invalid root-step username %q", user)
	}
	sourcePath = strings.TrimSpace(sourcePath)
	sha256Hex = strings.TrimSpace(sha256Hex)
	if !digest.IsLowerSHA256Hex(sha256Hex) {
		return RootStepItem{}, fmt.Errorf("launcher root step requires a 64-character lowercase SHA-256 hex digest, got %q", sha256Hex)
	}
	if sourcePath != "" && !validLauncherSourcePath(sourcePath) {
		return RootStepItem{}, fmt.Errorf("refused unsafe launcher source path %q", sourcePath)
	}

	installDir := launch.InstallDir()
	installPath := launch.InstallPath()
	lockDir := launcherLockDir()
	lockPath := launcherLockPath()
	sudoersDir := "/etc/sudoers.d"
	sudoersPath := LauncherSudoersPath(user)
	sudoersGlobPrefix := sudoersDir + "/" + brand.Name + "-"
	sudoersLine := LauncherSudoersLine(user)

	qDir := SingleQuotePOSIX(installDir)
	qBin := SingleQuotePOSIX(installPath)
	qSrc := qBin
	if sourcePath != "" {
		qSrc = SingleQuotePOSIX(sourcePath)
	}
	qSudoersDir := SingleQuotePOSIX(sudoersDir)
	qSudoers := SingleQuotePOSIX(sudoersPath)

	applyBody := []string{
		fmt.Sprintf("if [ -L %s ] || [ -d %s ]; then exit 1; fi", qDir, qBin),
		"install -d -m 0755 -o root -g root " + qDir,
		fmt.Sprintf("if [ ! -f %s ] || [ -L %s ]; then exit 1; fi", qSrc, qSrc),
		fmt.Sprintf("_bin_tmp=$(mktemp %s)", SingleQuotePOSIX(installPath+".XXXXXX")),
		fmt.Sprintf("install -m 0600 -o root -g root %s \"$_bin_tmp\"", qSrc),
		fmt.Sprintf("if ! printf '%%s  %%s\\n' %s \"$_bin_tmp\" | sha256sum -c - >/dev/null; then exit 1; fi",
			SingleQuotePOSIX(sha256Hex)),
		`chmod 0755 "$_bin_tmp"`,
		`mv -f "$_bin_tmp" ` + qBin,
		`_bin_tmp=""`,
		fmt.Sprintf("if [ -L %s ] || [ -d %s ]; then exit 1; fi", qSudoersDir, qSudoers),
		"install -d -m 0750 -o root -g root " + qSudoersDir,
		fmt.Sprintf("_sudoers_tmp=$(mktemp %s)", SingleQuotePOSIX(sudoersPath+".XXXXXX")),
		fmt.Sprintf("(umask 077; printf '%%s\\n' %s > \"$_sudoers_tmp\")", SingleQuotePOSIX(sudoersLine)),
		`chown root:root "$_sudoers_tmp"`,
		`chmod 0440 "$_sudoers_tmp"`,
		`if [ -x /usr/sbin/visudo ]; then _visudo=/usr/sbin/visudo; else _visudo=visudo; fi`,
		`if ! "$_visudo" -cf "$_sudoers_tmp"; then exit 1; fi`,
		`mv -f "$_sudoers_tmp" ` + qSudoers,
		`_sudoers_tmp=""`,
	}

	// Undo MUST remove this user's sudoers line first (isolation spec 14.4.6)
	// and keep the shared launcher binary while any other user's sudoers
	// drop-in remains active, under the same machine-wide lock as apply.
	undoBody := []string{
		"rm -f -- " + qSudoers,
		"_keep_launcher=0",
		fmt.Sprintf("for _f in %s*; do if [ -e \"$_f\" ] || [ -L \"$_f\" ]; then _keep_launcher=1; break; fi; done", SingleQuotePOSIX(sudoersGlobPrefix)),
		fmt.Sprintf("if [ \"$_keep_launcher\" -eq 0 ]; then rm -f -- %s; rmdir %s 2>/dev/null || true; fi", qBin, qDir),
	}

	return RootStepItem{
		ID:      "launcher",
		Command: launcherLockedBlock(lockDir, lockPath, applyBody),
		Why:     "install the signed root-owned slot launcher and one argument-less sudoers line for separate sandbox accounts.",
		Undo:    launcherLockedBlock(lockDir, lockPath, undoBody),
	}, nil
}

// launcherLockedBlock wraps body in a POSIX subshell that serialises slots and
// launcher apply and undo across users/installers with one host-side lock
// (flock with atomic mkdir fallback), refuses symlinks on the lock directory
// and lock file, and cleans up any uncommitted temp files on exit or signal.
// When an outer transaction already holds the lock (_launcher_lock_held=1),
// the inner block reuses it without re-acquiring.
func launcherLockedBlock(lockDir, lockPath string, body []string) string {
	var b strings.Builder
	w := func(line string) {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	qLockDir := SingleQuotePOSIX(lockDir)
	w("(")
	w("  _lockdir_parent=" + qLockDir)
	w("  _lock=" + SingleQuotePOSIX(lockPath))
	w(`  _bin_tmp=""`)
	w(`  _sudoers_tmp=""`)
	w(`  _lockdir=""`)
	w(`  _cleanup() { if [ -n "$_bin_tmp" ]; then rm -f -- "$_bin_tmp"; fi; if [ -n "$_sudoers_tmp" ]; then rm -f -- "$_sudoers_tmp"; fi; if [ -n "$_lockdir" ]; then rmdir -- "$_lockdir" 2>/dev/null || true; fi; }`)
	w("  trap _cleanup EXIT")
	w("  trap 'exit 129' HUP")
	w("  trap 'exit 130' INT")
	w("  trap 'exit 143' TERM")
	w(`  if [ "${_launcher_lock_held:-0}" -eq 0 ]; then`)
	w(`    if [ -L "$_lockdir_parent" ] || [ -L "$_lock" ]; then exit 1; fi`)
	w(`    install -d -m 0755 -o root -g root "$_lockdir_parent" || exit 1`)
	appendPOSIXLockAcquire(func(line string) { w("  " + line) }, 8)
	w(`    _launcher_lock_held=1`)
	w("  fi")
	for _, line := range body {
		w("  " + line)
	}
	b.WriteString(")")
	return b.String()
}

// PlanRootStepsWithOptions turns a host's sandbox.probe result into optional
// one-time root steps, including the optional `launcher` step when
// opts.SeparateAccounts is true (isolation spec 14.3, 14.4.2, 14.4.6).
// Unlike PlanRootSteps, it returns an actionable error when an explicitly
// requested option (such as SeparateAccounts) cannot be planned safely.
func PlanRootStepsWithOptions(p api.CapProbe, rt api.RuntimeStatus, opts RootStepOptions) (RootStepPlan, error) {
	now, afterProbe := api.LevelsFor(p, api.RuntimeStatus{})
	_, afterWithRT := api.LevelsFor(p, rt)
	plan := RootStepPlan{
		User:     strings.TrimSpace(p.User),
		NowLevel: now,
	}
	if p.OS != "" && p.OS != "linux" {
		if opts.SeparateAccounts {
			return plan, &UserError{
				Msg:  "separate accounts require a Linux host",
				Hint: "Omit --separate-accounts on non-Linux hosts.",
				Code: "unsupported_os",
				Kind: KindFailed,
			}
		}
		return plan, nil
	}
	if !validRootStepUser(plan.User) {
		if opts.SeparateAccounts {
			return plan, &UserError{
				Msg:  fmt.Sprintf("refused invalid Linux username %q for separate accounts", plan.User),
				Hint: "Use a non-root Linux account with --separate-accounts.",
				Code: "bad_user",
				Kind: KindUsage,
			}
		}
		return plan, nil
	}
	applied, priorSteps := collectPriorRootSteps(p.RootSteps)
	plan.PriorSteps = priorSteps

	steps, unlocked, needsReboot := planKVMRootSteps(p, plan.User, applied, now, afterWithRT)
	plan.NeedsReboot = needsReboot
	nitroSteps, nitroUnlocked := planNitroRootSteps(p, plan.User, applied, now, afterWithRT, opts.NitroSlots)
	steps = append(steps, nitroSteps...)
	if unlocked == now && nitroUnlocked != now {
		unlocked = nitroUnlocked
	}
	steps, unlocked = appendAppArmorRootSteps(steps, p, rt, plan.User, applied, now, unlocked, afterWithRT, afterProbe)
	if p.UserManager && !p.Linger && !applied["linger"] {
		steps = append(steps, RootStepItem{
			ID:      "linger",
			Command: "loginctl enable-linger " + plan.User,
			Why:     "sessions survive logout.",
			Undo:    "loginctl disable-linger " + plan.User,
		})
	}
	// Order `slots` before `launcher` so accounts and the root-owned store exist
	// before sudoers grants access, and undo reverses them to remove the sudoers
	// drop-in first (isolation spec 14.4.6).
	if opts.SeparateAccounts && !applied["slots"] {
		st, err := SlotsRootStep(plan.User)
		if err != nil {
			return plan, &UserError{
				Msg:  err.Error(),
				Hint: "Use a non-root Linux account with --separate-accounts.",
				Code: "bad_user",
				Kind: KindUsage,
			}
		}
		steps = append(steps, st)
	}
	if opts.SeparateAccounts && !applied["launcher"] {
		st, err := LauncherRootStep(plan.User, opts.LauncherSource, opts.LauncherSHA256)
		if err != nil {
			return plan, &UserError{
				Msg: fmt.Sprintf(
					"separate accounts are not available in this release build (%s ships separately while waiting for an outside security review): %v",
					brand.LaunchBinary, err,
				),
				Hint: "Omit --separate-accounts to prepare this host without separate slot accounts, or build from source with a launcher manifest to test it.",
				Code: "launcher_unavailable",
				Kind: KindFailed,
			}
		}
		steps = append(steps, st)
	}
	if len(steps) == 0 {
		return plan, nil
	}
	script, undoScript, undoPath, err := BuildRootScript(plan.User, steps, priorSteps...)
	if err != nil {
		return plan, err
	}
	plan.Steps = steps
	plan.Script = script
	plan.UndoScript = undoScript
	plan.UndoPath = undoPath
	plan.ScriptSHA256 = ScriptSHA256(script)
	if unlocked != now {
		plan.UnlocksLevel = unlocked
	}
	return plan, nil
}

// validLauncherSourcePath restricts optional launcher source paths to clean
// absolute paths with safe filename characters and no traversal.
func validLauncherSourcePath(p string) bool {
	if len(p) < 2 || len(p) > 256 || p[0] != '/' {
		return false
	}
	if path.Clean(p) != p {
		return false
	}
	for i := range len(p) {
		c := p[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func appendAppArmorRootSteps(steps []RootStepItem, p api.CapProbe, rt api.RuntimeStatus, user string, applied map[string]bool, now, unlocked, afterWithRT, afterProbe string) ([]RootStepItem, string) {
	if !p.UserNS && p.UserNSRestricted && !applied["userns-apparmor"] {
		steps = append(steps, usernsAppArmorStep())
		if unlocked == now {
			unlocked = pickUnlockedLevel(now, afterWithRT, afterProbe)
		}
	}
	if blocked, stale := gvisorBlockedByAppArmor(p, rt); blocked && (!applied["runsc-apparmor"] || stale) {
		steps = append(steps, runscAppArmorStep(user))
		if api.WallLevelRank(api.LevelGVisor) > api.WallLevelRank(unlocked) {
			unlocked = api.LevelGVisor
		}
	}
	return steps, unlocked
}

func gvisorBlockedByAppArmor(p api.CapProbe, rt api.RuntimeStatus) (blocked, stale bool) {
	for _, w := range p.Walls {
		if w.Level != api.LevelGVisor {
			continue
		}
		if w.OK || w.Facts["runsc_apparmor"] == "allowed" {
			return false, false
		}
		if w.Facts["runsc_apparmor"] == "blocked" {
			return true, w.Facts["runsc_apparmor_profile"] == "stale"
		}
		if (p.UserNSRestricted || w.Facts["apparmor_userns"] == "true") &&
			strings.Contains(strings.ToLower(w.Reason), "apparmor") {
			return true, w.Facts["runsc_apparmor_profile"] == "stale"
		}
	}
	if p.UserNSRestricted && runtimeStatusHasGVisor(p, rt) {
		return true, false
	}
	return false, false
}

func runtimeStatusHasGVisor(p api.CapProbe, rt api.RuntimeStatus) bool {
	if p.Kernel != "" {
		maj, minVal, ok := api.ParseKernelMajorMinor(p.Kernel)
		if !ok || maj < 5 || (maj == 5 && minVal < 6) {
			return false
		}
	}
	for _, it := range rt.Items {
		if it.Kind != "gvisor" {
			continue
		}
		if it.Arch != "" && p.Arch != "" && it.Arch != p.Arch {
			continue
		}
		return true
	}
	return false
}

// runscAppArmorStep builds the root step that installs and loads the minimal
// AppArmor 4.0 profile allowing pinned runsc to create user namespaces on
// Ubuntu 24.04+ hosts (isolation spec 14.4.3). It derives the runsc path on
// the host from the validated username and pinned release constant so remote
// probe text never enters the generated root script.
func runscAppArmorStep(user string) RootStepItem {
	profileName := brand.Name + "-runsc"
	profilePath := apparmor.RunscProfilePath(profileName)
	relRunsc := ".local/share/" + brand.Name + "/artefacts/runtime/" + wallpins.GVisorRuntimeArtifactName + "/runsc"
	qUser := SingleQuotePOSIX(user)
	qProfileName := SingleQuotePOSIX(profileName)
	qProfilePath := SingleQuotePOSIX(profilePath)
	qProfileTmpl := SingleQuotePOSIX(profilePath + ".XXXXXX")
	qRelRunsc := SingleQuotePOSIX(relRunsc)

	cmd := strings.Join([]string{
		"(",
		`  _aa_tmp=""`,
		`  _aa_cleanup() { if [ -n "$_aa_tmp" ]; then rm -f -- "$_aa_tmp"; fi; }`,
		"  trap _aa_cleanup EXIT",
		fmt.Sprintf("  _aa_home=$(getent passwd %s 2>/dev/null | cut -d: -f6 || true)", qUser),
		fmt.Sprintf("  if [ -z \"$_aa_home\" ]; then _aa_home=$(awk -F: -v u=%s '$1 == u { print $6; exit }' /etc/passwd); fi", qUser),
		`  _aa_home="${_aa_home%/}"`,
		`  case "$_aa_home" in`,
		"    /*) ;;",
		"    *) exit 1 ;;",
		"  esac",
		`  _aa_runsc="${_aa_home}/"` + qRelRunsc,
		`  case "$_aa_runsc" in`,
		"    *[!a-zA-Z0-9/._:+-]*) exit 1 ;;",
		"  esac",
		fmt.Sprintf("  if [ -L /etc/apparmor.d ] || [ -L %s ]; then exit 1; fi", qProfilePath),
		"  install -d -m 0755 -o root -g root /etc/apparmor.d",
		fmt.Sprintf("  _aa_tmp=$(mktemp %s)", qProfileTmpl),
		fmt.Sprintf(`  printf 'abi <abi/4.0>,\ninclude <tunables/global>\n\nprofile %%s %%s flags=(unconfined) {\n  userns,\n}\n' %s "$_aa_runsc" > "$_aa_tmp"`, qProfileName),
		`  chown root:root "$_aa_tmp" && chmod 0644 "$_aa_tmp" && mv -f "$_aa_tmp" ` + qProfilePath,
		`  _aa_tmp=""`,
		"  apparmor_parser -r " + qProfilePath,
		")",
	}, "\n")
	undo := fmt.Sprintf("if [ -f %s ]; then apparmor_parser -R %s && rm -f -- %s; fi", qProfilePath, qProfilePath, qProfilePath)
	return RootStepItem{
		ID:          "runsc-apparmor",
		Command:     cmd,
		Why:         "load an AppArmor profile for pinned runsc so gVisor walls work.",
		Undo:        undo,
		MachineWide: true,
	}
}
