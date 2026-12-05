package client_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestPlanRootStepsNitroACLAndUdev(t *testing.T) {
	p := api.CapProbe{
		OS:          "linux",
		Arch:        "arm64",
		Kernel:      "6.18.51-120.162.amzn2023.aarch64",
		User:        "ec2-user",
		UserManager: true,
		Linger:      true,
		HasSetfacl:  true,
		Bwrap:       true,
		LandlockABI: 5,
		Seccomp:     true,
		UserNS:      true,
		Nitro: &api.Nitro{
			Present: true,
			Usable:  false,
			Pools:   map[string]int64{"vcpus": 8, "vcpu_budget": 40, "pcie_slots": 8},
		},
		Sudo: true,
		Walls: []api.WallProbe{
			{
				Driver: "nitro",
				Level:  api.LevelMicroVM,
				OK:     false,
				Facts:  map[string]string{"nitro_present": "true", "nitro_usable": "false"},
			},
			{Driver: "process", Level: api.LevelProcess, OK: true},
		},
	}
	rt := api.RuntimeStatus{Items: []api.RuntimeItem{{Kind: "vmm", Name: "firecracker", Arch: "arm64", HostKernel: "5.10,6.1,6.18"}}}

	plan := client.PlanRootSteps(p, rt)
	if plan.UnlocksLevel != api.LevelMicroVM {
		t.Fatalf("UnlocksLevel = %q, want microvm", plan.UnlocksLevel)
	}
	if got := strings.Join(plan.StepIDs(), ","); got != "nitro-acl,nitro-udev" {
		t.Fatalf("steps = %q, want nitro-acl,nitro-udev", got)
	}
	if !strings.Contains(plan.Script, "setfacl -m u:ec2-user:rw /dev/nitro_enclaves") {
		t.Fatalf("script missing nitro-acl:\n%s", plan.Script)
	}
	wantRulePath := "/etc/udev/rules.d/50-" + brand.Name + "-nitro.rules"
	if !strings.Contains(plan.Script, wantRulePath) {
		t.Fatalf("script missing nitro-udev rule %s:\n%s", wantRulePath, plan.Script)
	}
	udevUndoIdx := strings.Index(plan.UndoScript, wantRulePath)
	aclUndoIdx := strings.Index(plan.UndoScript, "setfacl -x u:ec2-user /dev/nitro_enclaves")
	if udevUndoIdx < 0 || aclUndoIdx < 0 || udevUndoIdx >= aclUndoIdx {
		t.Fatalf("undo script must undo nitro-udev before nitro-acl:\n%s", plan.UndoScript)
	}

	// Without setfacl, neither nitro-acl nor nitro-udev is offered (spec 14.4.2).
	pNoACL := p
	pNoACL.HasSetfacl = false
	if got := client.PlanRootSteps(pNoACL, rt); len(got.Steps) != 0 {
		t.Fatalf("without setfacl offered unexpected nitro steps: %+v", got.Steps)
	}

	// Already applied steps are omitted.
	pDone := p
	pDone.RootSteps = []string{"nitro-acl", "nitro-udev"}
	if got := client.PlanRootSteps(pDone, rt); len(got.Steps) != 0 {
		t.Fatalf("already-applied nitro steps re-offered: %+v", got.Steps)
	}
}

func TestBuildNitroSlotsStepAndADR0049Undo(t *testing.T) {
	if _, err := client.BuildNitroSlotsStep("ec2-user", 0); err == nil {
		t.Fatal("BuildNitroSlotsStep(0) succeeded, want error")
	}
	if _, err := client.BuildNitroSlotsStep("ec2-user", -8); err == nil {
		t.Fatal("BuildNitroSlotsStep(-8) succeeded, want error")
	}
	if _, err := client.BuildNitroSlotsStep("root", 16); err == nil {
		t.Fatal("BuildNitroSlotsStep(root) succeeded, want error")
	}

	p := api.CapProbe{
		OS:          "linux",
		Arch:        "arm64",
		Kernel:      "6.18.51-120.162.amzn2023.aarch64",
		User:        "ec2-user",
		UserManager: true,
		Linger:      true,
		HasSetfacl:  true,
		Nitro: &api.Nitro{
			Present: true,
			Usable:  true,
			Pools:   map[string]int64{"vcpus": 8, "pcie_slots": 8},
		},
	}
	// Already >= requested slots -> omitted.
	if plan, err := client.PlanRootStepsWithOptions(p, api.RuntimeStatus{}, client.RootStepOptions{NitroSlots: 8}); err != nil || len(plan.Steps) != 0 {
		t.Fatalf("slots already satisfied offered steps: plan=%+v err=%v", plan.Steps, err)
	}
	plan, err := client.PlanRootStepsWithOptions(p, api.RuntimeStatus{}, client.RootStepOptions{NitroSlots: 24})
	if err != nil {
		t.Fatalf("PlanRootStepsWithOptions(24): %v", err)
	}
	if got := strings.Join(plan.StepIDs(), ","); got != "nitro-slots" {
		t.Fatalf("steps = %q, want nitro-slots", got)
	}
	if !plan.Steps[0].MachineWide || !strings.Contains(plan.Steps[0].Why, "128 MiB") || !strings.Contains(plan.Steps[0].Why, "reboot") {
		t.Fatalf("nitro-slots step metadata = %+v", plan.Steps[0])
	}

	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh execution test requires a Unix shell")
	}
	for name, sc := range map[string]string{"apply": plan.Script, "undo": plan.UndoScript} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(sc)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n %s failed: %v\n%s\n%s", name, err, out, sc)
		}
	}

	// Run the generated apply and ADR 0049 undo scripts in a temp sandbox.
	root := t.TempDir()
	bootFile := filepath.Join(root, "boot_id")
	slotsFile := filepath.Join(root, "pcie_slots")
	if err := os.WriteFile(bootFile, []byte("boot-uuid-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(slotsFile, []byte("8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rewrite := func(sc string) string {
		sc = strings.ReplaceAll(sc, "/var/lib/"+brand.Name, filepath.Join(root, brand.Name))
		sc = strings.ReplaceAll(sc, "/proc/sys/kernel/random/boot_id", bootFile)
		sc = strings.ReplaceAll(sc, "/sys/class/misc/nitro_enclaves/pcie_slots", slotsFile)
		sc = strings.ReplaceAll(sc, "install -d -m 0755 -o root -g root", "install -d -m 0755")
		sc = strings.ReplaceAll(sc, "chown root:root ", "true ")
		return sc
	}

	// 1. Apply raises pcie_slots from 8 -> 24 and records the journal.
	cmd := exec.Command("sh")
	cmd.Stdin = strings.NewReader(rewrite(plan.Script))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("apply script failed: %v\n%s", err, out)
	}
	gotSlots, err := os.ReadFile(slotsFile)
	if err != nil || strings.TrimSpace(string(gotSlots)) != "24" {
		t.Fatalf("pcie_slots after apply = %q (err=%v), want 24", strings.TrimSpace(string(gotSlots)), err)
	}
	stateDir := filepath.Join(root, brand.Name, "root-steps", "ec2-user")
	journalPath := filepath.Join(stateDir, "nitro-slots.json")
	jRaw, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatalf("read nitro-slots.json: %v", err)
	}
	var journal struct {
		Original int    `json:"original"`
		Applied  int    `json:"applied"`
		BootID   string `json:"boot_id"`
	}
	if err := json.Unmarshal(jRaw, &journal); err != nil {
		t.Fatalf("parse nitro-slots.json %q: %v", string(jRaw), err)
	}
	if journal.Original != 8 || journal.Applied != 24 || journal.BootID != "boot-uuid-1" {
		t.Fatalf("journal = %+v, want {8 24 boot-uuid-1}", journal)
	}

	// 2. Undo on the same boot reports retained donation, keeps nitro-slots.json,
	//    and never lowers pcie_slots (ADR 0049).
	undoBytes, err := os.ReadFile(filepath.Join(stateDir, "undo.sh"))
	if err != nil {
		t.Fatalf("read undo.sh: %v", err)
	}
	cmd = exec.Command("sh")
	cmd.Stdin = strings.NewReader(rewrite(string(undoBytes)))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("same-boot undo failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "stays allocated until the parent instance reboots") {
		t.Errorf("same-boot undo output = %q, want retained-donation message", string(out))
	}
	if gotSlots, _ = os.ReadFile(slotsFile); strings.TrimSpace(string(gotSlots)) != "24" {
		t.Errorf("same-boot undo mutated pcie_slots to %q, must stay 24", strings.TrimSpace(string(gotSlots)))
	}
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("same-boot undo deleted nitro-slots.json: %v", err)
	}

	// 3. After an independent reboot (new boot_id), undo removes the journal and
	//    stateDir without touching the new boot's pcie_slots (ADR 0049).
	if err := os.WriteFile(bootFile, []byte("boot-uuid-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(slotsFile, []byte("8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command("sh")
	cmd.Stdin = strings.NewReader(rewrite(string(undoBytes)))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("post-reboot undo failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(journalPath); !os.IsNotExist(err) {
		t.Errorf("post-reboot undo left nitro-slots.json behind: %v", err)
	}
	if gotSlots, _ = os.ReadFile(slotsFile); strings.TrimSpace(string(gotSlots)) != "8" {
		t.Errorf("post-reboot undo mutated new boot's pcie_slots to %q, want 8", strings.TrimSpace(string(gotSlots)))
	}
}

func TestCleanCapProbeCleansNitroPoolKeys(t *testing.T) {
	dirty := "vcpus\x1b[31m"
	wantKey := client.CleanLine(dirty)
	orig := api.CapProbe{
		Nitro: &api.Nitro{
			Present: true,
			Usable:  true,
			Pools:   map[string]int64{dirty: 8},
		},
	}
	cleaned := client.CleanCapProbe(orig)
	if cleaned.Nitro == nil || cleaned.Nitro.Pools[wantKey] != 8 {
		t.Fatalf("CleanCapProbe Nitro = %+v, want cleaned key %q=8", cleaned.Nitro, wantKey)
	}
	if _, leaked := cleaned.Nitro.Pools[dirty]; leaked {
		t.Fatalf("CleanCapProbe kept control byte in Nitro.Pools: %+v", cleaned.Nitro.Pools)
	}
	if orig.Nitro.Pools[dirty] != 8 {
		t.Fatal("CleanCapProbe mutated caller's original Nitro.Pools map")
	}
}

func TestNitroUdevSharedRulesFileMultiUserApplyUndo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh execution test requires a Unix shell")
	}
	probeFor := func(user string) api.CapProbe {
		return api.CapProbe{
			OS: "linux", Arch: "arm64", Kernel: "6.18.51-120.162.amzn2023.aarch64",
			User: user, UserManager: true, Linger: true, HasSetfacl: true,
			Nitro: &api.Nitro{Present: true, Usable: false},
			Walls: []api.WallProbe{
				{Driver: "nitro", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"nitro_present": "true", "nitro_usable": "false"}},
			},
		}
	}
	rt := api.RuntimeStatus{Items: []api.RuntimeItem{{Kind: "vmm", Name: "firecracker", Arch: "arm64", HostKernel: "5.10,6.1,6.18"}}}
	planA := client.PlanRootSteps(probeFor("alice"), rt)
	planB := client.PlanRootSteps(probeFor("bob"), rt)

	var udevA, udevB client.RootStepItem
	for _, st := range planA.Steps {
		if st.ID == "nitro-udev" {
			udevA = st
		}
	}
	for _, st := range planB.Steps {
		if st.ID == "nitro-udev" {
			udevB = st
		}
	}
	if udevA.ID == "" || udevB.ID == "" {
		t.Fatalf("missing nitro-udev step: alice=%+v bob=%+v", planA.Steps, planB.Steps)
	}

	root := t.TempDir()
	rulesFile := filepath.Join(root, "50-"+brand.Name+"-nitro.rules")
	realPath := "/etc/udev/rules.d/50-" + brand.Name + "-nitro.rules"
	runSh := func(sc string) {
		t.Helper()
		sc = "set -eu\n" + sc
		sc = strings.ReplaceAll(sc, realPath, rulesFile)
		sc = strings.ReplaceAll(sc, "chown root:root ", "true ")
		cmd := exec.Command("sh")
		cmd.Stdin = strings.NewReader(sc)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh failed: %v\n%s\n--- script ---\n%s", err, out, sc)
		}
	}

	// Alice applies, then Bob applies (and re-applies): both lines must be present without duplicates.
	runSh(udevA.Command)
	runSh(udevB.Command)
	runSh(udevB.Command)
	got, err := os.ReadFile(rulesFile)
	if err != nil {
		t.Fatalf("read shared rules file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(got)), "\n")
	if len(lines) != 2 || !strings.Contains(string(got), "u:alice:rw") || !strings.Contains(string(got), "u:bob:rw") {
		t.Fatalf("after alice+bob apply, rules =\n%s", string(got))
	}

	// Alice undoes: Bob's entry must survive in the shared file (ADR 0049).
	runSh(udevA.Undo)
	got, err = os.ReadFile(rulesFile)
	if err != nil {
		t.Fatalf("alice undo deleted shared rules file while bob still present: %v", err)
	}
	if strings.Contains(string(got), "u:alice:rw") || !strings.Contains(string(got), "u:bob:rw") {
		t.Fatalf("after alice undo, rules =\n%s", string(got))
	}

	// Bob undoes: file is now empty and must be removed.
	runSh(udevB.Undo)
	if _, err := os.Stat(rulesFile); !os.IsNotExist(err) {
		t.Fatalf("bob undo left empty rules file behind: %v", err)
	}
}

func TestNitroSlotsFailedWriteLeavesNoJournal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh execution test requires a Unix shell")
	}
	st, err := client.BuildNitroSlotsStep("ec2-user", 24)
	if err != nil {
		t.Fatalf("BuildNitroSlotsStep: %v", err)
	}
	script, _, _, err := client.BuildRootScript("ec2-user", []client.RootStepItem{st})
	if err != nil {
		t.Fatalf("BuildRootScript: %v", err)
	}
	root := t.TempDir()
	bootFile := filepath.Join(root, "boot_id")
	if err := os.WriteFile(bootFile, []byte("boot-fail-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Point pcie_slots at a directory so redirection fails under set -eu.
	badSlots := filepath.Join(root, "unwritable-dir")
	if err := os.MkdirAll(badSlots, 0o700); err != nil {
		t.Fatal(err)
	}
	sc := strings.ReplaceAll(script, "/var/lib/"+brand.Name, filepath.Join(root, brand.Name))
	sc = strings.ReplaceAll(sc, "/proc/sys/kernel/random/boot_id", bootFile)
	sc = strings.ReplaceAll(sc, "/sys/class/misc/nitro_enclaves/pcie_slots", badSlots)
	sc = strings.ReplaceAll(sc, "install -d -m 0755 -o root -g root", "install -d -m 0755")
	sc = strings.ReplaceAll(sc, "chown root:root ", "true ")

	cmd := exec.Command("sh")
	cmd.Stdin = strings.NewReader(sc)
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("expected apply script to fail on unwritable pcie_slots, got ok:\n%s", out)
	}
	journalPath := filepath.Join(root, brand.Name, "root-steps", "ec2-user", "nitro-slots.json")
	if _, err := os.Stat(journalPath); !os.IsNotExist(err) {
		t.Fatalf("failed pcie_slots write must not leave nitro-slots.json behind: %v", err)
	}
}

func TestNitroJournalGuardSurvivesMergeAndSameBootReapply(t *testing.T) {
	// 1. MergeRootUndoScripts retains prev's nitro-slots.json conditional footer
	//    even if next has a legacy unconditional rm -rf footer.
	prevNitro := "#!/bin/sh\n# Undoes the root step that test prepared for me. Run it as root.\n# undo nitro-slots\necho keep\nif [ -f '/var/lib/x/root-steps/me/nitro-slots.json' ]; then rm -f -- '/var/lib/x/root-steps/me/applied.json'; else rm -rf -- '/var/lib/x/root-steps/me'; fi\nrmdir '/var/lib/x/root-steps' '/var/lib/x' 2>/dev/null || true\nexit 0\n"
	nextLegacy := "#!/bin/sh\n# Undoes the root step that test prepared for me. Run it as root.\n# undo kvm-acl\nsetfacl -x u:me /dev/kvm\nrm -rf -- '/var/lib/x/root-steps/me'\nrmdir '/var/lib/x/root-steps' '/var/lib/x' 2>/dev/null || true\nexit 0\n"
	merged := client.MergeRootUndoScripts(prevNitro, nextLegacy)
	if !strings.Contains(merged, "nitro-slots.json") {
		t.Fatalf("MergeRootUndoScripts dropped nitro-slots.json guard:\n%s", merged)
	}
	if strings.Count(merged, "nitro-slots.json") != 1 {
		t.Fatalf("MergeRootUndoScripts duplicated nitro-slots.json guard:\n%s", merged)
	}

	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh execution test requires a Unix shell")
	}

	// 2. Apply nitro-slots -> run same-boot undo (keeps nitro-slots.json + undo.sh,
	//    deletes applied.json) -> apply non-Nitro step on the same boot -> run undo.sh:
	//    no duplicated footer lines and nitro-slots.json stays intact on the same boot.
	root := t.TempDir()
	bootFile := filepath.Join(root, "boot_id")
	slotsFile := filepath.Join(root, "pcie_slots")
	if err := os.WriteFile(bootFile, []byte("boot-same-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(slotsFile, []byte("8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rewrite := func(sc string) string {
		sc = strings.ReplaceAll(sc, "/var/lib/"+brand.Name, filepath.Join(root, brand.Name))
		sc = strings.ReplaceAll(sc, "/proc/sys/kernel/random/boot_id", bootFile)
		sc = strings.ReplaceAll(sc, "/sys/class/misc/nitro_enclaves/pcie_slots", slotsFile)
		sc = strings.ReplaceAll(sc, "install -d -m 0755 -o root -g root", "install -d -m 0755")
		sc = strings.ReplaceAll(sc, "chown root:root ", "true ")
		return sc
	}
	runSh := func(sc string) {
		t.Helper()
		cmd := exec.Command("sh")
		cmd.Stdin = strings.NewReader(rewrite(sc))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh failed: %v\n%s", err, out)
		}
	}

	nitroStep, err := client.BuildNitroSlotsStep("me", 16)
	if err != nil {
		t.Fatal(err)
	}
	applyNitro, _, _, err := client.BuildRootScript("me", []client.RootStepItem{nitroStep})
	if err != nil {
		t.Fatal(err)
	}
	runSh(applyNitro)

	stateDir := filepath.Join(root, brand.Name, "root-steps", "me")
	undoPath := filepath.Join(stateDir, "undo.sh")
	journalPath := filepath.Join(stateDir, "nitro-slots.json")

	undo1, err := os.ReadFile(undoPath)
	if err != nil {
		t.Fatal(err)
	}
	runSh(string(undo1))
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("first same-boot undo removed journal: %v", err)
	}

	// Re-apply a non-Nitro step on the same boot with empty priorSteps (applied.json was removed).
	nonNitro := client.RootStepItem{ID: "kvm-acl", Command: "true kvm-acl", Why: "open /dev/kvm", Undo: "true undo-kvm-acl"}
	applyNonNitro, _, _, err := client.BuildRootScript("me", []client.RootStepItem{nonNitro})
	if err != nil {
		t.Fatal(err)
	}
	runSh(applyNonNitro)

	undo2Bytes, err := os.ReadFile(undoPath)
	if err != nil {
		t.Fatal(err)
	}
	undo2 := string(undo2Bytes)
	if got := strings.Count(undo2, "if [ -f "); got != 2 {
		// One inside # undo nitro-slots body, one in the single footer line.
		t.Fatalf("expected 2 conditional lines (1 body + 1 footer), got %d:\n%s", got, undo2)
	}
	runSh(undo2)
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("same-boot undo after non-Nitro re-apply deleted nitro-slots.json: %v", err)
	}
}
