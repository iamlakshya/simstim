package client

import (
	"fmt"
	"path"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply/digest"
	"github.com/iamlakshya/simstim/internal/supply/launch"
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
		"userns-apparmor", "io-uring-off", "vsock-modules",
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
	sudoersDir := "/etc/sudoers.d"
	sudoersPath := LauncherSudoersPath(user)
	sudoersGlobPrefix := sudoersDir + "/" + brand.Name + "-"
	sudoersLine := LauncherSudoersLine(user)

	qDir := SingleQuotePOSIX(installDir)
	qBin := SingleQuotePOSIX(installPath)
	qBinNew := SingleQuotePOSIX(installPath + ".new")
	qSrc := qBin
	if sourcePath != "" {
		qSrc = SingleQuotePOSIX(sourcePath)
	}
	qSudoersDir := SingleQuotePOSIX(sudoersDir)
	qSudoers := SingleQuotePOSIX(sudoersPath)
	qSudoersNew := SingleQuotePOSIX(sudoersPath + ".new")

	var cmd strings.Builder
	fmt.Fprintf(&cmd, "if [ -L %s ] || [ -d %s ]; then exit 1; fi\n", qDir, qBin)
	fmt.Fprintf(&cmd, "install -d -m 0755 -o root -g root %s\n", qDir)
	fmt.Fprintf(&cmd, "if [ ! -f %s ] || [ -L %s ]; then exit 1; fi\n", qSrc, qSrc)
	fmt.Fprintf(&cmd, "rm -f -- %s\n", qBinNew)
	fmt.Fprintf(&cmd, "install -m 0600 -o root -g root %s %s\n", qSrc, qBinNew)
	fmt.Fprintf(&cmd, "if ! printf '%%s  %%s\\n' %s %s | sha256sum -c - >/dev/null; then rm -f -- %s; exit 1; fi\n",
		SingleQuotePOSIX(sha256Hex), qBinNew, qBinNew)
	fmt.Fprintf(&cmd, "chmod 0755 %s\n", qBinNew)
	fmt.Fprintf(&cmd, "mv -f %s %s\n", qBinNew, qBin)
	fmt.Fprintf(&cmd, "if [ -L %s ] || [ -d %s ]; then exit 1; fi\n", qSudoersDir, qSudoers)
	fmt.Fprintf(&cmd, "install -d -m 0750 -o root -g root %s\n", qSudoersDir)
	fmt.Fprintf(&cmd, "rm -f -- %s\n", qSudoersNew)
	fmt.Fprintf(&cmd, "(umask 077; printf '%%s\\n' %s > %s)\n", SingleQuotePOSIX(sudoersLine), qSudoersNew)
	fmt.Fprintf(&cmd, "chown root:root %s\n", qSudoersNew)
	fmt.Fprintf(&cmd, "chmod 0440 %s\n", qSudoersNew)
	cmd.WriteString("if [ -x /usr/sbin/visudo ]; then _visudo=/usr/sbin/visudo; else _visudo=visudo; fi\n")
	fmt.Fprintf(&cmd, "if ! \"$_visudo\" -cf %s; then rm -f -- %s; exit 1; fi\n", qSudoersNew, qSudoersNew)
	fmt.Fprintf(&cmd, "mv -f %s %s", qSudoersNew, qSudoers)

	// Undo MUST remove this user's sudoers line first (isolation spec 14.4.6)
	// and keep the shared launcher binary while any other user's sudoers
	// drop-in remains active.
	undo := strings.Join([]string{
		"rm -f -- " + qSudoers,
		"_keep_launcher=0",
		fmt.Sprintf("for _f in %s*; do if [ -e \"$_f\" ] || [ -L \"$_f\" ]; then _keep_launcher=1; break; fi; done", SingleQuotePOSIX(sudoersGlobPrefix)),
		fmt.Sprintf("if [ \"$_keep_launcher\" -eq 0 ]; then rm -f -- %s; rmdir %s 2>/dev/null || true; fi", qBin, qDir),
	}, "\n")

	return RootStepItem{
		ID:      "launcher",
		Command: cmd.String(),
		Why:     "install the signed root-owned slot launcher and one argument-less sudoers line for separate sandbox accounts.",
		Undo:    undo,
	}, nil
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
	if !p.UserNS && p.UserNSRestricted && !applied["userns-apparmor"] {
		steps = append(steps, usernsAppArmorStep())
		if unlocked == now {
			unlocked = pickUnlockedLevel(now, afterWithRT, afterProbe)
		}
	}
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
				Msg:  err.Error(),
				Hint: fmt.Sprintf("Use a release build that ships %s for this host's architecture, or omit --separate-accounts.", brand.LaunchBinary),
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
