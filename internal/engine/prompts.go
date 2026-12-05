package engine

import "fmt"

// Prompt is one row of the canonical prompt table (docs/contributing/cli-spec.md
// 6.2, decision 0066). It is the single source of truth carrying both the CLI
// flag and the API request field that answer a question when input is off.
type Prompt struct {
	// ID is the stable machine-readable key of the prompt.
	ID string
	// Command is the CLI command path that asks, such as "host add".
	Command string
	// Flag is the CLI flag that answers the question, such as "--yes" or "-y".
	// Empty only for interactive-only Keep prompts that have "None" in the
	// prompt table of docs/contributing/cli-spec.md 6.2.
	Flag string
	// Field is the API / JSON-RPC / MCP request field that answers the question.
	Field string
	// AnswerKind describes the expected answer shape (bool, string, choice, list).
	AnswerKind AnswerKind
	// Default is the answer that Enter gives for boolean confirmations.
	Default bool
	// Keep is true when taking Default changes nothing the user did not ask for:
	// with input off, the operation takes Default and says so instead of failing
	// with exit code 4.
	Keep bool
}

// Canonical prompt IDs. A task that adds a prompt adds its ID here, its row in
// Prompts() and its row in docs/contributing/cli-spec.md 6.2 (verified by
// TestEveryPromptHasARow). Callers look up immutable Prompt values through
// FindPrompt, MustPrompt or Prompts so prompt metadata cannot be mutated
// process-wide.
const (
	PromptIDInstallHelper         = "host.add.install_helper"
	PromptIDHostKey               = "host.add.host_key"
	PromptIDHostRekey             = "host.rekey.confirm"
	PromptIDAddAgents             = "host.add.agents"
	PromptIDAddRootStep           = "host.add.root_step"
	PromptIDAddRootStepConfirm    = "host.add.root_step_confirm"
	PromptIDMakeFolder            = "new.mkdir"
	PromptIDSetupScript           = "new.setup_script"
	PromptIDRepoGrants            = "new.allow"
	PromptIDAllowWake             = "new.allow_wake"
	PromptIDTrustHost             = "session.trust_host"
	PromptIDUpgradeRuntime        = "session.upgrade_runtime"
	PromptIDCarryConversation     = "session.carry_conversation"
	PromptIDFix                   = "doctor.fix"
	PromptIDHostFix               = "host.doctor.fix"
	PromptIDDestroy               = "host.destroy.confirm"
	PromptIDHostRmDestroy         = "host.rm.destroy"
	PromptIDHostRmPurge           = "host.rm.purge"
	PromptIDHostRmDeleteLogins    = "host.rm.delete_logins"
	PromptIDHostRmRootStep        = "host.rm.root_step"
	PromptIDHostRmRootStepRun     = "host.rm.root_step_run"
	PromptIDHostRmRootStepConfirm = "host.rm.root_step_confirm"
	PromptIDHostSetTrust          = "host.set.trust"
	PromptIDSetup                 = "setup.yes"
	PromptIDSSHConfig             = "ssh_config.yes"
	PromptIDOpenSSHConfig         = "open.ssh_config"
	PromptIDCPFlagged             = "cp.allow_flagged"
	PromptIDPullFlagged           = "pull.allow_flagged"
	PromptIDDelete                = "rm.confirm"
	PromptIDPrune                 = "prune.confirm"
	PromptIDRewind                = "rewind.confirm"
	PromptIDRestart               = "attach.restart"
	PromptIDPolicyApply           = "policy.apply.confirm"
	PromptIDPolicyLearn           = "policy.learn.confirm"
	PromptIDUpgradeHosts          = "upgrade.hosts"
)

// Prompts returns a fresh slice containing every row in the canonical prompt
// table. Modifying the returned slice has no effect on subsequent calls.
func Prompts() []Prompt {
	return []Prompt{
		{ID: PromptIDInstallHelper, Command: "host add", Flag: "--yes", Field: "install_helper", AnswerKind: AnswerBool},
		{ID: PromptIDHostKey, Command: "host add", Flag: "--host-key", Field: "host_key", AnswerKind: AnswerString},
		{ID: PromptIDHostRekey, Command: "host rekey", Flag: "--confirm", Field: "confirm", AnswerKind: AnswerString},
		{ID: PromptIDAddAgents, Command: "host add", Flag: "--yes", Field: "skip_agents", AnswerKind: AnswerBool, Keep: true},
		{ID: PromptIDAddRootStep, Command: "host add", Flag: "--root-step", Field: "root_step", AnswerKind: AnswerChoice},
		{ID: PromptIDAddRootStepConfirm, Command: "host add", Flag: "--root-step", Field: "root_step_confirm", AnswerKind: AnswerString},
		{ID: PromptIDMakeFolder, Command: "new", Flag: "--mkdir", Field: "mkdir", AnswerKind: AnswerBool},
		{ID: PromptIDSetupScript, Command: "new", Flag: "--setup-script", Field: "setup_script", AnswerKind: AnswerBool, Keep: true},
		{ID: PromptIDRepoGrants, Command: "new", Flag: "--allow", Field: "allow", AnswerKind: AnswerList, Keep: true},
		{ID: PromptIDAllowWake, Command: "new", Flag: "--allow-wake", Field: "allow_wake", AnswerKind: AnswerBool},
		{ID: PromptIDTrustHost, Command: "new", Flag: "", Field: "trust_host", AnswerKind: AnswerBool, Default: false, Keep: true},
		{ID: PromptIDUpgradeRuntime, Command: "new", Flag: "", Field: "upgrade_runtime", AnswerKind: AnswerBool, Default: false, Keep: true},
		{ID: PromptIDCarryConversation, Command: "run", Flag: "", Field: "carry_conversation", AnswerKind: AnswerBool, Default: false, Keep: true},
		{ID: PromptIDFix, Command: "doctor", Flag: "-y", Field: "confirm_fixes", AnswerKind: AnswerBool},
		{ID: PromptIDHostFix, Command: "host doctor", Flag: "-y", Field: "confirm_fixes", AnswerKind: AnswerBool},
		{ID: PromptIDDestroy, Command: "host destroy", Flag: "-y", Field: "confirm", AnswerKind: AnswerBool},
		{ID: PromptIDHostRmDestroy, Command: "host rm", Flag: "--confirm", Field: "confirm", AnswerKind: AnswerString},
		{ID: PromptIDHostRmPurge, Command: "host rm", Flag: "--confirm", Field: "confirm", AnswerKind: AnswerString},
		{ID: PromptIDHostRmDeleteLogins, Command: "host rm", Flag: "--delete-logins", Field: "delete_logins", AnswerKind: AnswerBool, Default: false, Keep: true},
		{ID: PromptIDHostRmRootStep, Command: "host rm", Flag: "--root-step", Field: "root_step", AnswerKind: AnswerChoice},
		{ID: PromptIDHostRmRootStepRun, Command: "host rm", Flag: "--root-step", Field: "root_step", AnswerKind: AnswerBool},
		{ID: PromptIDHostRmRootStepConfirm, Command: "host rm", Flag: "--root-step", Field: "root_step_confirm", AnswerKind: AnswerString},
		{ID: PromptIDHostSetTrust, Command: "host set", Flag: "--confirm", Field: "confirm", AnswerKind: AnswerString},
		{ID: PromptIDSetup, Command: "setup", Flag: "--yes", Field: "yes", AnswerKind: AnswerBool},
		{ID: PromptIDSSHConfig, Command: "ssh-config", Flag: "--yes", Field: "yes", AnswerKind: AnswerBool, Keep: true},
		{ID: PromptIDOpenSSHConfig, Command: "open", Flag: "--yes", Field: "yes", AnswerKind: AnswerBool},
		{ID: PromptIDCPFlagged, Command: "cp", Flag: "--allow-flagged", Field: "allow_flagged", AnswerKind: AnswerBool},
		{ID: PromptIDPullFlagged, Command: "pull", Flag: "--allow-flagged", Field: "allow_flagged", AnswerKind: AnswerBool},
		{ID: PromptIDDelete, Command: "rm", Flag: "-y", Field: "confirm", AnswerKind: AnswerBool},
		{ID: PromptIDPrune, Command: "prune", Flag: "-y", Field: "confirm", AnswerKind: AnswerBool},
		{ID: PromptIDRewind, Command: "rewind", Flag: "-y", Field: "confirm", AnswerKind: AnswerBool},
		{ID: PromptIDRestart, Command: "attach", Flag: "--restart", Field: "restart", AnswerKind: AnswerBool, Default: true},
		{ID: PromptIDPolicyApply, Command: "policy apply", Flag: "-y", Field: "confirm", AnswerKind: AnswerBool},
		{ID: PromptIDPolicyLearn, Command: "policy learn", Flag: "-y", Field: "confirm", AnswerKind: AnswerBool},
		{ID: PromptIDUpgradeHosts, Command: "upgrade", Flag: "-y", Field: "upgrade_hosts", AnswerKind: AnswerBool, Default: false, Keep: true},
	}
}

// FindPrompt looks up a prompt row by its stable ID.
func FindPrompt(id string) (Prompt, bool) {
	for _, p := range Prompts() {
		if p.ID == id {
			return p, true
		}
	}
	return Prompt{}, false
}

// MustPrompt returns the canonical Prompt row for id, panicking if id is not
// registered in Prompts().
func MustPrompt(id string) Prompt {
	p, ok := FindPrompt(id)
	if !ok {
		panic(fmt.Sprintf("engine: unknown prompt ID %q", id))
	}
	return p
}
