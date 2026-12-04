package client

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/apparmor"
	"github.com/iamlakshya/simstim/internal/brand"
)

// RootStepItem describes one privileged one-time host setup step shown to the
// user before anything runs (isolation spec 14.4.2).
type RootStepItem struct {
	ID          string
	Command     string
	Why         string
	Undo        string
	MachineWide bool
}

// RootStepPlan is the client's complete privileged setup plan for a host, built
// from its read-only sandbox probe (isolation spec 14.3, 14.4.3).
type RootStepPlan struct {
	User         string
	PriorSteps   []string
	Steps        []RootStepItem
	Script       string
	UndoScript   string
	UndoPath     string
	ScriptSHA256 string
	NowLevel     string
	UnlocksLevel string
	NeedsReboot  bool
}

// strictRootUserRE matches valid non-root POSIX usernames for generated root
// scripts (isolation spec 14.4.3: ^[a-z_][a-z0-9_-]{0,31}$).
var strictRootUserRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// RuntimeStatusFromManifest converts a release manifest's runtime items into
// the RuntimeStatus summary accepted by api.LevelsFor.
func RuntimeStatusFromManifest(m api.RuntimeManifest, arch string) api.RuntimeStatus {
	var items []api.RuntimeItem
	for _, it := range m.ItemsForArch(arch) {
		switch it.Kind {
		case "vmm", "gvisor":
			items = append(items, api.RuntimeItem{
				Kind: it.Kind,
				Name: it.Name,
				Arch: it.Arch,
			})
		}
	}
	return api.RuntimeStatus{Items: items}
}

// PlanRootSteps turns a host's sandbox.probe result into optional one-time root
// steps (isolation spec 14.3, 14.4.2, decision 0053). The helper never runs
// sudo for these; the client shows every line and its SHA-256 first.
func PlanRootSteps(p api.CapProbe, rt api.RuntimeStatus) RootStepPlan {
	return PlanRootStepsWith(p, rt, RootStepOptions{})
}

// PlanRootStepsWith plans optional one-time root steps including user-requested
// options such as --nitro-slots (isolation spec 14.3, 14.4.2, decision 0049).
func PlanRootStepsWith(p api.CapProbe, rt api.RuntimeStatus, opts RootStepOptions) RootStepPlan {
	plan, _ := PlanRootStepsWithOptions(p, rt, opts)
	return plan
}

func collectPriorRootSteps(rawSteps []string) (map[string]bool, []string) {
	applied := make(map[string]bool, len(rawSteps))
	prior := make([]string, 0, len(rawSteps))
	for _, raw := range rawSteps {
		s := strings.TrimSpace(raw)
		if s == "" || applied[s] {
			continue
		}
		applied[s] = true
		prior = append(prior, s)
	}
	return applied, prior
}

func planKVMRootSteps(p api.CapProbe, user string, applied map[string]bool, now, afterWithRT string) (steps []RootStepItem, unlocked string, needsReboot bool) {
	unlocked = now
	if !kvmUnlocksMicroVM(p, afterWithRT) {
		return nil, unlocked, false
	}
	unlocked = api.LevelMicroVM
	if p.HasSetfacl && !applied["kvm-acl"] {
		steps = append(steps, RootStepItem{
			ID:      "kvm-acl",
			Command: fmt.Sprintf("setfacl -m u:%s:rw /dev/kvm", user),
			Why:     "open /dev/kvm now",
			Undo:    fmt.Sprintf("setfacl -x u:%s /dev/kvm", user),
		})
	}
	group := p.KVM.Group
	if group == "" {
		group = "kvm"
	}
	if group == "kvm" && !p.KVM.InGroup && !applied["kvm-group"] {
		steps = append(steps, RootStepItem{
			ID:      "kvm-group",
			Command: "usermod -aG kvm " + user,
			Why:     "keep access after a reboot",
			Undo:    fmt.Sprintf("gpasswd -d %s kvm", user),
		})
	}
	return steps, unlocked, !p.HasSetfacl && !p.KVM.InGroup
}

func usernsAppArmorStep() RootStepItem {
	return RootStepItem{
		ID:          "userns-apparmor",
		Command:     usernsAppArmorCommand(),
		Why:         "load Ubuntu's bubblewrap AppArmor profile so unprivileged process walls work.",
		Undo:        "if [ -f /etc/apparmor.d/bwrap-userns-restrict ]; then apparmor_parser -R /etc/apparmor.d/bwrap-userns-restrict && rm -f -- /etc/apparmor.d/bwrap-userns-restrict; fi",
		MachineWide: true,
	}
}

func pickUnlockedLevel(now, afterWithRT, afterProbe string) string {
	if afterWithRT != now {
		return afterWithRT
	}
	if afterProbe != now {
		return afterProbe
	}
	return now
}

func validRootStepUser(user string) bool {
	return user != "" && user != "root" && strictRootUserRE.MatchString(user)
}

func kvmUnlocksMicroVM(p api.CapProbe, afterRoot string) bool {
	if !p.KVM.Present || p.KVM.Usable || p.KVM.StaleGroup() {
		return false
	}
	if afterRoot == api.LevelMicroVM {
		return true
	}
	for _, w := range p.Walls {
		if w.Level == api.LevelMicroVM && !w.OK && w.Facts["kvm"] == "present" && w.Facts["kvm_usable"] == "false" {
			return true
		}
	}
	return false
}

// usernsAppArmorCommand returns the client's fixed AppArmor setup command.
// Remote probe text never enters the root script (isolation spec 14.4.3).
func usernsAppArmorCommand() string {
	raw := apparmor.FallbackCmd()
	if rest, ok := strings.CutPrefix(raw, "sudo sh -c "); ok {
		if unq, ok := unquoteSinglePOSIX(rest); ok {
			return unq
		}
	}
	return strings.TrimPrefix(raw, "sudo ")
}

func unquoteSinglePOSIX(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '\'' || s[len(s)-1] != '\'' {
		return "", false
	}
	inner := s[1 : len(s)-1]
	return strings.ReplaceAll(inner, `'\''`, "'"), true
}

const rootStepDoneMarker = "__ROOT_STEP_DONE__"

// BuildRootScript generates a strict POSIX /bin/sh root-step script and its
// matching undo script, writing undo.sh before any change (preserving any
// earlier undo lines after the new ones) and recording all earlier and new
// applied steps under /var/lib/<brand>/root-steps/<user>/ (spec 14.4.3).
func BuildRootScript(user string, steps []RootStepItem, priorSteps ...string) (script, undoScript, undoPath string, err error) {
	if !validRootStepUser(user) {
		return "", "", "", fmt.Errorf("refused invalid root-step username %q", user)
	}
	if len(steps) == 0 {
		return "", "", "", errors.New("root step script needs at least one step")
	}

	rootBase := "/var/lib/" + brand.Name
	rootStepsDir := rootBase + "/root-steps"
	stateDir := rootStepsDir + "/" + user
	undoPath = stateDir + "/undo.sh"
	appliedPath := stateDir + "/applied.json"

	headerAndNew, footerLines, undoScript, err := buildRootUndoParts(user, stateDir, rootStepsDir, rootBase, steps)
	if err != nil {
		return "", "", "", err
	}

	var b strings.Builder
	b.WriteString("#!/bin/sh\nset -eu\numask 022\n")
	fmt.Fprintf(&b, "# %s one-time host setup for %s\n", brand.DisplayName, user)
	fmt.Fprintf(&b, "install -d -m 0755 -o root -g root %s %s %s\n",
		SingleQuotePOSIX(rootBase), SingleQuotePOSIX(rootStepsDir), SingleQuotePOSIX(stateDir))
	appendRootAccountLock(&b, stateDir, undoPath, appliedPath)
	appendRootUndoUpdate(&b, undoPath, rootStepsDir, rootBase, headerAndNew, footerLines)
	appendRootStepApplies(&b, user, appliedPath, steps, priorSteps)
	fmt.Fprintf(&b, "\necho %s\n", rootStepDoneMarker)

	return b.String(), undoScript, undoPath, nil
}

// appendRootAccountLock serialises concurrent root-step runs targeting the same
// host account across undo.sh merging, step execution and applied.json updates
// using flock on fd 7 (avoiding inner subshells' fd 8 and fd 9) with an atomic
// mkdir fallback and symlink refusal.
func appendRootAccountLock(b *strings.Builder, stateDir, undoPath, appliedPath string) {
	qState := SingleQuotePOSIX(stateDir)
	qLock := SingleQuotePOSIX(stateDir + "/.lock")
	qUndo := SingleQuotePOSIX(undoPath)
	qApplied := SingleQuotePOSIX(appliedPath)
	fmt.Fprintf(b, "_rs_lock=%s\n", qLock)
	b.WriteString("_rs_tmp=\"\"\n_rs_lockdir=\"\"\n")
	b.WriteString("_rs_cleanup() {\n  if [ -n \"$_rs_tmp\" ]; then rm -f -- \"$_rs_tmp\"; fi\n  if [ -n \"$_rs_lockdir\" ]; then rmdir -- \"$_rs_lockdir\" 2>/dev/null || true; fi\n}\n")
	b.WriteString("trap _rs_cleanup EXIT\ntrap 'exit 129' HUP\ntrap 'exit 130' INT\ntrap 'exit 143' TERM\n")
	fmt.Fprintf(b, "if [ -L %s ] || [ -L \"$_rs_lock\" ] || [ -L %s ] || [ -L %s ]; then exit 1; fi\n", qState, qUndo, qApplied)
	b.WriteString("if command -v flock >/dev/null 2>&1; then\n  exec 7>\"$_rs_lock\"\n  flock -w 30 7\nelse\n")
	b.WriteString("  _rs_cand=\"${_rs_lock}.d\"\n  if [ -L \"$_rs_cand\" ]; then exit 1; fi\n  _rs_i=0\n")
	b.WriteString("  while ! mkdir -- \"$_rs_cand\" 2>/dev/null; do\n    if [ -L \"$_rs_cand\" ]; then exit 1; fi\n    _rs_i=$((_rs_i + 1))\n    if [ \"$_rs_i\" -ge 300 ]; then exit 1; fi\n    sleep 0.1 2>/dev/null || sleep 1\n  done\n  _rs_lockdir=\"$_rs_cand\"\nfi\n")
	fmt.Fprintf(b, "if [ -L %s ] || [ -L %s ]; then exit 1; fi\n", qUndo, qApplied)
}

func buildRootUndoParts(user, stateDir, rootStepsDir, rootBase string, steps []RootStepItem) (headerAndNew string, footerLines []string, standalone string, err error) {
	var head strings.Builder
	head.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&head, "# Undoes the root step that %s prepared for %s. Run it as root.\n", brand.DisplayName, user)
	head.WriteString("_rc=0\n")
	for _, st := range steps {
		if !allowedRootStepID(st.ID) {
			return "", nil, "", fmt.Errorf("refused unknown root step %q", st.ID)
		}
		if st.Command == "" {
			return "", nil, "", fmt.Errorf("invalid root step %q", st.ID)
		}
	}
	for i := len(steps) - 1; i >= 0; {
		if j := launcherTxSpanBack(steps, i); j < i {
			head.WriteString(formatLauncherTxUndo(steps[j : i+1]))
			head.WriteString("\n[ \"$?\" -eq 0 ] || _rc=1\n")
			i = j - 1
			continue
		}
		st := steps[i]
		if strings.TrimSpace(st.Undo) != "" {
			fmt.Fprintf(&head, "# undo %s\n(\nset -e\n%s\n)\n[ \"$?\" -eq 0 ] || _rc=1\n", st.ID, st.Undo)
		}
		i--
	}
	journalPath := stateDir + "/" + nitroSlotsJournalName
	cleanupLine := fmt.Sprintf(
		`if [ "$_rc" -eq 0 ]; then if [ -f %s ]; then rm -f -- %s; else rm -rf -- %s; fi; fi`,
		SingleQuotePOSIX(journalPath), SingleQuotePOSIX(stateDir+"/applied.json"), SingleQuotePOSIX(stateDir),
	)
	footerLines = []string{
		cleanupLine,
		fmt.Sprintf(`if [ "$_rc" -eq 0 ]; then rmdir %s %s 2>/dev/null || true; fi`, SingleQuotePOSIX(rootStepsDir), SingleQuotePOSIX(rootBase)),
		`exit "$_rc"`,
	}
	headerAndNew = head.String()
	standalone = headerAndNew + strings.Join(footerLines, "\n") + "\n"
	return headerAndNew, footerLines, standalone, nil
}

// appendRootUndoUpdate writes a new undo.sh atomically via mktemp before any
// change, placing new undo lines ahead of any earlier undo lines already on
// the host under the per-account lock.
func appendRootUndoUpdate(b *strings.Builder, undoPath, rootStepsDir, rootBase, headerAndNew string, footerLines []string) {
	qUndo := SingleQuotePOSIX(undoPath)
	footer := strings.Join(footerLines, "\n") + "\n"
	legacyRmdir := fmt.Sprintf("rmdir %s %s 2>/dev/null || true", SingleQuotePOSIX(rootStepsDir), SingleQuotePOSIX(rootBase))
	fmt.Fprintf(b, "_rs_tmp=$(mktemp %s)\n", SingleQuotePOSIX(undoPath+".XXXXXX"))
	b.WriteString("{\n")
	fmt.Fprintf(b, "  printf '%%s' %s\n", SingleQuotePOSIX(headerAndNew))
	fmt.Fprintf(b, "  if [ -f %s ]; then\n", qUndo)
	b.WriteString("    while IFS= read -r _line || [ -n \"$_line\" ]; do\n")
	b.WriteString("      case \"$_line\" in\n")
	fmt.Fprintf(b, "        '#!/bin/sh'|'# Undoes the root step'*|'_rc=0'|'rm -rf -- '*|'if [ -f '*%s*'; else rm -rf -- '*|'if [ \"$_rc\" -eq 0 ]; then '*|%s|'exit 0'|'exit \"$_rc\"') ;;\n",
		nitroSlotsJournalName, SingleQuotePOSIX(legacyRmdir))
	b.WriteString("        *) printf '%s\\n' \"$_line\" ;;\n")
	b.WriteString("      esac\n")
	fmt.Fprintf(b, "    done < %s\n", qUndo)
	b.WriteString("  fi\n")
	fmt.Fprintf(b, "  printf '%%s' %s\n", SingleQuotePOSIX(footer))
	b.WriteString("} > \"$_rs_tmp\"\n")
	fmt.Fprintf(b, "chown root:root \"$_rs_tmp\" && chmod 0700 \"$_rs_tmp\" && mv -f \"$_rs_tmp\" %s\n", qUndo)
	b.WriteString("_rs_tmp=\"\"\n")
}

func appendRootStepApplies(b *strings.Builder, user, appliedPath string, steps []RootStepItem, priorSteps []string) {
	qApplied := SingleQuotePOSIX(appliedPath)
	qAppliedTmpl := SingleQuotePOSIX(appliedPath + ".XXXXXX")
	qUser := SingleQuotePOSIX(user)
	b.WriteString("_rs_steps=\"\"\n")
	b.WriteString("_rs_add_step() {\n  case \" $_rs_steps \" in\n    *\" $1 \"*) ;;\n    *) _rs_steps=\"${_rs_steps:+$_rs_steps }$1\" ;;\n  esac\n}\n")
	b.WriteString("_rs_load_applied() {\n")
	fmt.Fprintf(b, "  if [ -f %s ]; then\n    _rs_raw=$(tr -d ' \\t\\r\\n\"' < %s)\n", qApplied, qApplied)
	b.WriteString("    case \"$_rs_raw\" in\n      *'steps:['*']'*)\n")
	b.WriteString("        _rs_arr=\"${_rs_raw#*steps:\\[}\"\n        _rs_arr=\"${_rs_arr%%\\]*}\"\n")
	b.WriteString("        _rs_old_ifs=\"$IFS\"\n        IFS=','\n        set -f\n")
	b.WriteString("        for _rs_id in $_rs_arr; do\n          case \"$_rs_id\" in\n            ''|*[!a-z0-9-]*) ;;\n            *) _rs_add_step \"$_rs_id\" ;;\n          esac\n        done\n")
	b.WriteString("        set +f\n        IFS=\"$_rs_old_ifs\"\n        ;;\n    esac\n  fi\n}\n")
	b.WriteString("_rs_write_applied() {\n  _rs_json_items=\"\"\n  for _rs_id in $_rs_steps; do\n    _rs_json_items=\"${_rs_json_items:+$_rs_json_items,}\\\"${_rs_id}\\\"\"\n  done\n")
	fmt.Fprintf(b, "  _rs_tmp=$(mktemp %s)\n", qAppliedTmpl)
	fmt.Fprintf(b, "  if printf '{\"user\":\"%%s\",\"steps\":[%%s]}\\n' %s \"$_rs_json_items\" > \"$_rs_tmp\" && chown root:root \"$_rs_tmp\" && chmod 0644 \"$_rs_tmp\" && mv -f \"$_rs_tmp\" %s; then\n", qUser, qApplied)
	b.WriteString("    _rs_tmp=\"\"\n  else\n    rm -f -- \"$_rs_tmp\"\n    _rs_tmp=\"\"\n    return 1\n  fi\n}\n")
	b.WriteString("_rs_load_applied\n")
	for _, raw := range priorSteps {
		id := strings.TrimSpace(raw)
		if id == "" || !allowedRootStepID(id) {
			continue
		}
		fmt.Fprintf(b, "_rs_add_step %s\n", SingleQuotePOSIX(id))
	}
	formatStepApply := func(idx int, st RootStepItem) []string {
		cmdLines := strings.Split(st.Command, "\n")
		lines := make([]string, 0, len(cmdLines)+3)
		lines = append(lines, "echo "+SingleQuotePOSIX(fmt.Sprintf("%d/%d %s", idx+1, len(steps), st.ID)))
		lines = append(lines, cmdLines...)
		lines = append(lines,
			"_rs_add_step "+SingleQuotePOSIX(st.ID),
			"_rs_write_applied",
		)
		return lines
	}
	for i := 0; i < len(steps); {
		if j := launcherTxSpanForward(steps, i); j > i {
			var txBody []string
			for k := i; k <= j; k++ {
				txBody = append(txBody, formatStepApply(k, steps[k])...)
			}
			b.WriteByte('\n')
			b.WriteString(launcherLockedBlock(launcherLockDir(), launcherLockPath(), txBody))
			b.WriteByte('\n')
			for k := i; k <= j; k++ {
				fmt.Fprintf(b, "_rs_add_step %s\n", SingleQuotePOSIX(steps[k].ID))
			}
			i = j + 1
			continue
		}
		b.WriteByte('\n')
		b.WriteString(strings.Join(formatStepApply(i, steps[i]), "\n"))
		b.WriteByte('\n')
		i++
	}
}

func launcherTxSpanForward(steps []RootStepItem, start int) int {
	if !isLauncherTxStep(steps[start].ID) {
		return start
	}
	j := start
	for j+1 < len(steps) && isLauncherTxStep(steps[j+1].ID) {
		j++
	}
	return j
}

func launcherTxSpanBack(steps []RootStepItem, end int) int {
	if !isLauncherTxStep(steps[end].ID) {
		return end
	}
	j := end
	for j > 0 && isLauncherTxStep(steps[j-1].ID) {
		j--
	}
	return j
}

// StepIDs returns the ordered IDs of the steps in p.
func (p RootStepPlan) StepIDs() []string {
	ids := make([]string, 0, len(p.Steps))
	for _, st := range p.Steps {
		ids = append(ids, st.ID)
	}
	return ids
}

// WriteRootStepScript writes script into dir/<brand>-root-<host>.sh with mode
// 0600 and returns its path and SHA-256 hex digest (isolation spec 14.2.2).
func WriteRootStepScript(dir, hostName, script string) (path, sum string, err error) {
	return writeRootScriptFile(dir, "root", hostName, script)
}

// RootApplyCommand prepares an interactive `ssh -t ... /usr/bin/sudo /bin/sh -c ...`
// command for running a root-step script on an SSH host from the CLI or TUI
// (isolation spec 14.2.6, 14.4.4).
func RootApplyCommand(ctx context.Context, h Host, script string) (*exec.Cmd, error) {
	s := NewSSH(ctx, h, true)
	remote := "/usr/bin/sudo /bin/sh -c " + SingleQuotePOSIX(script)
	return s.Command(ctx, remote, "-t")
}

// RunRootApplyScript executes a generated root-step script on h through sudo
// (using a TTY over SSH when interactive so the user types their password
// directly into sudo, or `sudo -n` without a TTY when non-interactive) and
// merges the laptop's RootStepRecord on success so `host rm --purge` can undo
// both earlier and newly applied steps.
func RunRootApplyScript(ctx context.Context, h Host, t Transport, plan RootStepPlan, interactive bool) error {
	return RunRootApplyScriptWithHint(ctx, h, t, plan, interactive, "")
}

// RunRootApplyScriptWithHint runs plan on h like RunRootApplyScript, using
// printHint (when non-empty) in failure Try hints so callers such as
// `host prepare --separate-accounts` preserve their exact command line.
func RunRootApplyScriptWithHint(ctx context.Context, h Host, t Transport, plan RootStepPlan, interactive bool, printHint string) error {
	if strings.TrimSpace(printHint) == "" {
		printHint = fmt.Sprintf("%s host add %s --root-step print", brand.Name, ShellQuote(h.Name))
	}
	var err error
	if s, ok := t.(*SSH); ok && interactive && InputAllowed(ctx) {
		err = runRootApplyInteractive(ctx, h, s, plan.Script, printHint)
	} else {
		err = runRootApplyNonInteractive(ctx, h, t, plan.Script, printHint)
	}
	if err != nil {
		return err
	}
	return storeFromContext(ctx).RecordRootStepsContext(ctx, RootStepRecord{
		Host:         h.Name,
		User:         plan.User,
		Steps:        plan.StepIDs(),
		UndoScript:   plan.UndoScript,
		UndoPath:     plan.UndoPath,
		ScriptSHA256: plan.ScriptSHA256,
		Mode:         "run",
	})
}

func runRootApplyInteractive(ctx context.Context, h Host, s *SSH, script, printHint string) error {
	remote := "/usr/bin/sudo /bin/sh -c " + SingleQuotePOSIX(script)
	cmd, err := s.Command(ctx, remote, "-t")
	if err != nil {
		return err
	}
	st := StreamsFrom(ctx)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = st.In, st.Out, st.Err
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &UserError{
			Msg:  fmt.Sprintf("the root step failed on %s: %s", h.Name, CleanLine(err.Error())),
			Hint: printHint,
			Code: "root_step_failed",
		}
	}
	return nil
}

func runRootApplyNonInteractive(ctx context.Context, h Host, t Transport, script, printHint string) error {
	remote := "/usr/bin/sudo -n /bin/sh -c " + SingleQuotePOSIX(script)
	var stdin *strings.Reader
	hint := printHint
	if h.IsSessionMachine() {
		// Per-session provider machines (spec 21.8, Q29) run the root step
		// over the provider's transport with the script on stdin.
		remote = "sudo -n /bin/sh -s"
		stdin = strings.NewReader(script)
		hint = fmt.Sprintf("%s host doctor %s", brand.Name, ShellQuote(h.Name))
	}
	var out []byte
	var err error
	if stdin != nil {
		out, err = t.Run(ctx, remote, stdin)
	} else {
		out, err = t.Run(ctx, remote, nil)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &UserError{
			Msg:  fmt.Sprintf("the root step failed on %s: %s", h.Name, CleanLine(err.Error())),
			Hint: hint,
			Code: "root_step_failed",
		}
	}
	if !strings.Contains(string(out), rootStepDoneMarker) {
		return &UserError{
			Msg:  fmt.Sprintf("the root step on %s stopped before finishing", h.Name),
			Hint: hint,
			Code: "root_step_failed",
		}
	}
	return nil
}
