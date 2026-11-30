package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/wallpins"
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
	now, afterProbe := api.LevelsFor(p, api.RuntimeStatus{})
	_, afterWithRT := api.LevelsFor(p, rt)
	plan := RootStepPlan{
		User:     strings.TrimSpace(p.User),
		NowLevel: now,
	}
	if (p.OS != "" && p.OS != "linux") || !validRootStepUser(plan.User) {
		return plan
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
	if len(steps) == 0 {
		return plan
	}
	script, undoScript, undoPath, err := BuildRootScript(plan.User, steps, priorSteps...)
	if err != nil {
		return plan
	}
	plan.Steps = steps
	plan.Script = script
	plan.UndoScript = undoScript
	plan.UndoPath = undoPath
	plan.ScriptSHA256 = ScriptSHA256(script)
	if unlocked != now {
		plan.UnlocksLevel = unlocked
	}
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
		Undo:        "rm -f /etc/apparmor.d/bwrap-userns-restrict && apparmor_parser -R /etc/apparmor.d/bwrap-userns-restrict 2>/dev/null || true",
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
	raw := wallpins.AppArmorFallbackCmd()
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
	appendRootUndoUpdate(&b, undoPath, headerAndNew, footerLines)
	if err := appendRootStepApplies(&b, user, appliedPath, steps, priorSteps); err != nil {
		return "", "", "", err
	}
	fmt.Fprintf(&b, "\necho %s\n", rootStepDoneMarker)

	return b.String(), undoScript, undoPath, nil
}

func buildRootUndoParts(user, stateDir, rootStepsDir, rootBase string, steps []RootStepItem) (headerAndNew string, footerLines []string, standalone string, err error) {
	var head strings.Builder
	head.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&head, "# Undoes the root step that %s prepared for %s. Run it as root.\n", brand.DisplayName, user)
	for i := len(steps) - 1; i >= 0; i-- {
		st := steps[i]
		if st.ID == "" || st.Command == "" {
			return "", nil, "", fmt.Errorf("invalid root step %q", st.ID)
		}
		if strings.TrimSpace(st.Undo) != "" {
			fmt.Fprintf(&head, "# undo %s\n%s\n", st.ID, st.Undo)
		}
	}
	journalPath := stateDir + "/" + nitroSlotsJournalName
	cleanupLine := fmt.Sprintf("if [ -f %s ]; then rm -f -- %s; else rm -rf -- %s; fi",
		SingleQuotePOSIX(journalPath), SingleQuotePOSIX(stateDir+"/applied.json"), SingleQuotePOSIX(stateDir))
	footerLines = []string{
		cleanupLine,
		fmt.Sprintf("rmdir %s %s 2>/dev/null || true", SingleQuotePOSIX(rootStepsDir), SingleQuotePOSIX(rootBase)),
		"exit 0",
	}
	headerAndNew = head.String()
	standalone = headerAndNew + strings.Join(footerLines, "\n") + "\n"
	return headerAndNew, footerLines, standalone, nil
}

// appendRootUndoUpdate writes a new undo.sh atomically before any change,
// placing new undo lines ahead of any earlier undo lines already on the host.
func appendRootUndoUpdate(b *strings.Builder, undoPath, headerAndNew string, footerLines []string) {
	qUndo := SingleQuotePOSIX(undoPath)
	qNew := SingleQuotePOSIX(undoPath + ".new")
	footer := strings.Join(footerLines, "\n") + "\n"
	b.WriteString("{\n")
	fmt.Fprintf(b, "  printf '%%s' %s\n", SingleQuotePOSIX(headerAndNew))
	fmt.Fprintf(b, "  if [ -f %s ]; then\n", qUndo)
	b.WriteString("    while IFS= read -r _line || [ -n \"$_line\" ]; do\n")
	b.WriteString("      case \"$_line\" in\n")
	fmt.Fprintf(b, "        '#!/bin/sh'|'# Undoes the root step'*|'rm -rf -- '*|'if [ -f '*%s*'; else rm -rf -- '*|%s|%s|'exit 0') ;;\n",
		nitroSlotsJournalName, SingleQuotePOSIX(footerLines[0]), SingleQuotePOSIX(footerLines[1]))
	b.WriteString("        *) printf '%s\\n' \"$_line\" ;;\n")
	b.WriteString("      esac\n")
	fmt.Fprintf(b, "    done < %s\n", qUndo)
	b.WriteString("  fi\n")
	fmt.Fprintf(b, "  printf '%%s' %s\n", SingleQuotePOSIX(footer))
	fmt.Fprintf(b, "} > %s\n", qNew)
	fmt.Fprintf(b, "chown root:root %s && chmod 0700 %s && mv -f %s %s\n", qNew, qNew, qNew, qUndo)
}

func appendRootStepApplies(b *strings.Builder, user, appliedPath string, steps []RootStepItem, priorSteps []string) error {
	done := make([]string, 0, len(priorSteps)+len(steps))
	seen := make(map[string]bool, len(priorSteps)+len(steps))
	for _, raw := range priorSteps {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		done = append(done, id)
	}
	qApplied := SingleQuotePOSIX(appliedPath)
	qAppliedNew := SingleQuotePOSIX(appliedPath + ".new")
	for i, st := range steps {
		fmt.Fprintf(b, "\necho %s\n", SingleQuotePOSIX(fmt.Sprintf("%d/%d %s", i+1, len(steps), st.ID)))
		b.WriteString(st.Command + "\n")
		if !seen[st.ID] {
			seen[st.ID] = true
			done = append(done, st.ID)
		}
		appliedDoc, err := json.Marshal(struct {
			User  string   `json:"user"`
			Steps []string `json:"steps"`
		}{User: user, Steps: done})
		if err != nil {
			return fmt.Errorf("encode applied root steps: %w", err)
		}
		fmt.Fprintf(b, "printf '%%s\\n' %s > %s\n", SingleQuotePOSIX(string(appliedDoc)), qAppliedNew)
		fmt.Fprintf(b, "chown root:root %s && chmod 0644 %s && mv -f %s %s\n", qAppliedNew, qAppliedNew, qAppliedNew, qApplied)
	}
	return nil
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
	safe := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, hostName)
	if safe == "" {
		safe = "host"
	}
	path = filepath.Join(dir, fmt.Sprintf("%s-root-%s.sh", brand.Name, safe))
	if err := writePrivateAtomic(path, []byte(script)); err != nil {
		return "", "", err
	}
	return path, ScriptSHA256(script), nil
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
	if s, ok := t.(*SSH); ok && interactive && InputAllowed(ctx) {
		remote := "/usr/bin/sudo /bin/sh -c " + SingleQuotePOSIX(plan.Script)
		cmd, err := s.Command(ctx, remote, "-t")
		if err != nil {
			return err
		}
		st := StreamsFrom(ctx)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = st.In, st.Out, st.Err
		if err := cmd.Run(); err != nil {
			return &UserError{
				Msg:  fmt.Sprintf("the root step failed on %s: %v", h.Name, err),
				Hint: fmt.Sprintf("%s host add %s --root-step print", brand.Name, ShellQuote(h.Name)),
				Code: "root_step_failed",
			}
		}
	} else if h.IsSessionMachine() {
		// Per-session provider machines (spec 21.8, Q29) run the root step
		// over the provider's transport with the script on stdin.
		out, err := t.Run(ctx, "sudo -n /bin/sh -s", strings.NewReader(plan.Script))
		if err != nil {
			return &UserError{
				Msg:  fmt.Sprintf("the root step failed on %s: %v", h.Name, err),
				Hint: fmt.Sprintf("%s host doctor %s", brand.Name, ShellQuote(h.Name)),
				Code: "root_step_failed",
			}
		}
		if len(out) > 0 && !strings.Contains(string(out), rootStepDoneMarker) {
			return &UserError{
				Msg:  fmt.Sprintf("the root step on %s stopped before finishing", h.Name),
				Hint: fmt.Sprintf("%s host doctor %s", brand.Name, ShellQuote(h.Name)),
				Code: "root_step_failed",
			}
		}
	} else {
		remote := "/usr/bin/sudo -n /bin/sh -c " + SingleQuotePOSIX(plan.Script)
		out, err := t.Run(ctx, remote, nil)
		if err != nil {
			return &UserError{
				Msg:  fmt.Sprintf("the root step failed on %s: %v", h.Name, err),
				Hint: fmt.Sprintf("%s host add %s --root-step print", brand.Name, ShellQuote(h.Name)),
				Code: "root_step_failed",
			}
		}
		if len(out) > 0 && !strings.Contains(string(out), rootStepDoneMarker) {
			return &UserError{
				Msg:  fmt.Sprintf("the root step on %s stopped before finishing", h.Name),
				Hint: fmt.Sprintf("%s host add %s --root-step print", brand.Name, ShellQuote(h.Name)),
				Code: "root_step_failed",
			}
		}
	}
	return RecordRootSteps(RootStepRecord{
		Host:         h.Name,
		User:         plan.User,
		Steps:        plan.StepIDs(),
		UndoScript:   plan.UndoScript,
		UndoPath:     plan.UndoPath,
		ScriptSHA256: plan.ScriptSHA256,
		Mode:         "run",
	})
}
