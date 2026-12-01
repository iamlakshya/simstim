package engine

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

// Canonical prompt table entries. A task that adds a prompt adds its row here
// and to docs/contributing/cli-spec.md 6.2 (verified by TestEveryPromptHasARow).
var (
	PromptInstallHelper         = Prompt{ID: "host.add.install_helper", Command: "host add", Flag: "--yes", Field: "install_helper", AnswerKind: AnswerBool}
	PromptHostKey               = Prompt{ID: "host.add.host_key", Command: "host add", Flag: "--host-key", Field: "host_key", AnswerKind: AnswerString}
	PromptHostRekey             = Prompt{ID: "host.rekey.confirm", Command: "host rekey", Flag: "--confirm", Field: "confirm", AnswerKind: AnswerString}
	PromptAddAgents             = Prompt{ID: "host.add.agents", Command: "host add", Flag: "--yes", Field: "skip_agents", AnswerKind: AnswerBool, Keep: true}
	PromptAddRootStep           = Prompt{ID: "host.add.root_step", Command: "host add", Flag: "--root-step", Field: "root_step", AnswerKind: AnswerChoice}
	PromptAddRootStepConfirm    = Prompt{ID: "host.add.root_step_confirm", Command: "host add", Flag: "--root-step", Field: "root_step_confirm", AnswerKind: AnswerString}
	PromptMakeFolder            = Prompt{ID: "new.mkdir", Command: "new", Flag: "--mkdir", Field: "mkdir", AnswerKind: AnswerBool}
	PromptSetupScript           = Prompt{ID: "new.setup_script", Command: "new", Flag: "--setup-script", Field: "setup_script", AnswerKind: AnswerBool, Keep: true}
	PromptRepoGrants            = Prompt{ID: "new.allow", Command: "new", Flag: "--allow", Field: "allow", AnswerKind: AnswerList, Keep: true}
	PromptAllowWake             = Prompt{ID: "new.allow_wake", Command: "new", Flag: "--allow-wake", Field: "allow_wake", AnswerKind: AnswerBool}
	PromptTrustHost             = Prompt{ID: "session.trust_host", Command: "new", Flag: "", Field: "trust_host", AnswerKind: AnswerBool, Default: false, Keep: true}
	PromptUpgradeRuntime        = Prompt{ID: "session.upgrade_runtime", Command: "new", Flag: "", Field: "upgrade_runtime", AnswerKind: AnswerBool, Default: false, Keep: true}
	PromptCarryConversation     = Prompt{ID: "session.carry_conversation", Command: "run", Flag: "", Field: "carry_conversation", AnswerKind: AnswerBool, Default: false, Keep: true}
	PromptFix                   = Prompt{ID: "doctor.fix", Command: "doctor", Flag: "-y", Field: "confirm_fixes", AnswerKind: AnswerBool}
	PromptHostFix               = Prompt{ID: "host.doctor.fix", Command: "host doctor", Flag: "-y", Field: "confirm_fixes", AnswerKind: AnswerBool}
	PromptDestroy               = Prompt{ID: "host.destroy.confirm", Command: "host destroy", Flag: "-y", Field: "confirm", AnswerKind: AnswerBool}
	PromptHostRmDestroy         = Prompt{ID: "host.rm.destroy", Command: "host rm", Flag: "--confirm", Field: "confirm", AnswerKind: AnswerString}
	PromptHostRmPurge           = Prompt{ID: "host.rm.purge", Command: "host rm", Flag: "--confirm", Field: "confirm", AnswerKind: AnswerString}
	PromptHostRmDeleteLogins    = Prompt{ID: "host.rm.delete_logins", Command: "host rm", Flag: "--delete-logins", Field: "delete_logins", AnswerKind: AnswerBool, Default: false, Keep: true}
	PromptHostRmRootStep        = Prompt{ID: "host.rm.root_step", Command: "host rm", Flag: "--root-step", Field: "root_step", AnswerKind: AnswerChoice}
	PromptHostRmRootStepRun     = Prompt{ID: "host.rm.root_step_run", Command: "host rm", Flag: "--root-step", Field: "root_step", AnswerKind: AnswerBool}
	PromptHostRmRootStepConfirm = Prompt{ID: "host.rm.root_step_confirm", Command: "host rm", Flag: "--root-step", Field: "root_step_confirm", AnswerKind: AnswerString}
	PromptHostSetTrust          = Prompt{ID: "host.set.trust", Command: "host set", Flag: "--confirm", Field: "confirm", AnswerKind: AnswerString}
	PromptSetup                 = Prompt{ID: "setup.yes", Command: "setup", Flag: "--yes", Field: "yes", AnswerKind: AnswerBool}
	PromptSSHConfig             = Prompt{ID: "ssh_config.yes", Command: "ssh-config", Flag: "--yes", Field: "yes", AnswerKind: AnswerBool, Keep: true}
	PromptOpenSSHConfig         = Prompt{ID: "open.ssh_config", Command: "open", Flag: "--yes", Field: "yes", AnswerKind: AnswerBool}
	PromptCPFlagged             = Prompt{ID: "cp.allow_flagged", Command: "cp", Flag: "--allow-flagged", Field: "allow_flagged", AnswerKind: AnswerBool}
	PromptPullFlagged           = Prompt{ID: "pull.allow_flagged", Command: "pull", Flag: "--allow-flagged", Field: "allow_flagged", AnswerKind: AnswerBool}
	PromptDelete                = Prompt{ID: "rm.confirm", Command: "rm", Flag: "-y", Field: "confirm", AnswerKind: AnswerBool}
	PromptPrune                 = Prompt{ID: "prune.confirm", Command: "prune", Flag: "-y", Field: "confirm", AnswerKind: AnswerBool}
	PromptRewind                = Prompt{ID: "rewind.confirm", Command: "rewind", Flag: "-y", Field: "confirm", AnswerKind: AnswerBool}
	PromptRestart               = Prompt{ID: "attach.restart", Command: "attach", Flag: "--restart", Field: "restart", AnswerKind: AnswerBool, Default: true}
	PromptPolicyApply           = Prompt{ID: "policy.apply.confirm", Command: "policy apply", Flag: "-y", Field: "confirm", AnswerKind: AnswerBool}
	PromptPolicyLearn           = Prompt{ID: "policy.learn.confirm", Command: "policy learn", Flag: "-y", Field: "confirm", AnswerKind: AnswerBool}
	PromptUpgradeHosts          = Prompt{ID: "upgrade.hosts", Command: "upgrade", Flag: "-y", Field: "upgrade_hosts", AnswerKind: AnswerBool, Default: false, Keep: true}
)

var promptTable = []Prompt{
	PromptInstallHelper,
	PromptHostKey,
	PromptHostRekey,
	PromptAddAgents,
	PromptAddRootStep,
	PromptAddRootStepConfirm,
	PromptMakeFolder,
	PromptSetupScript,
	PromptRepoGrants,
	PromptAllowWake,
	PromptTrustHost,
	PromptUpgradeRuntime,
	PromptCarryConversation,
	PromptFix,
	PromptHostFix,
	PromptDestroy,
	PromptHostRmDestroy,
	PromptHostRmPurge,
	PromptHostRmDeleteLogins,
	PromptHostRmRootStep,
	PromptHostRmRootStepRun,
	PromptHostRmRootStepConfirm,
	PromptHostSetTrust,
	PromptSetup,
	PromptSSHConfig,
	PromptOpenSSHConfig,
	PromptCPFlagged,
	PromptPullFlagged,
	PromptDelete,
	PromptPrune,
	PromptRewind,
	PromptRestart,
	PromptPolicyApply,
	PromptPolicyLearn,
	PromptUpgradeHosts,
}

// Prompts returns a copy of every row in the canonical prompt table.
func Prompts() []Prompt {
	out := make([]Prompt, len(promptTable))
	copy(out, promptTable)
	return out
}

// FindPrompt looks up a prompt row by its stable ID.
func FindPrompt(id string) (Prompt, bool) {
	for _, p := range promptTable {
		if p.ID == id {
			return p, true
		}
	}
	return Prompt{}, false
}
