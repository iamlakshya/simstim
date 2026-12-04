package client

// Kind is the kind of an error. The exit code comes from it, never from the
// error's text (docs/contributing/cli-spec.md, section 5).
type Kind int

// The kinds of an error. The zero Kind is KindFailed.
const (
	// KindFailed: the command could not do its job.
	KindFailed Kind = iota
	// KindUsage: the command line or a config file is wrong.
	KindUsage
	// KindNotFound: a named thing does not exist.
	KindNotFound
	// KindNeedsAnswer: the command needs an answer, and input is off.
	KindNeedsAnswer
	// KindRefused: a policy or a tier refuses the action.
	KindRefused
	// KindTimeout: a wait ran out of time before the target state was reached.
	KindTimeout
	// KindCancelled: the user or a signal cancelled.
	KindCancelled
)

var kindNames = [...]string{"failed", "usage", "not_found", "needs_answer", "refused", "timeout", "cancelled"}

// String is the kind's name, as machine output writes it: "failed",
// "usage", "not_found", "needs_answer", "refused", "timeout" or "cancelled".
func (k Kind) String() string {
	if k < 0 || int(k) >= len(kindNames) {
		return kindNames[KindFailed]
	}
	return kindNames[k]
}

// ExitCode returns the CLI exit code for k (docs/contributing/cli-spec.md 5.1).
func (k Kind) ExitCode() int {
	switch k {
	case KindUsage:
		return 2
	case KindNotFound:
		return 3
	case KindNeedsAnswer:
		return 4
	case KindRefused:
		return 5
	case KindTimeout:
		return 124
	case KindCancelled:
		return 130
	default:
		return 1
	}
}

// HostKind is the kind of an error code that a host sends. An unknown code
// is KindFailed.
func HostKind(code string) Kind {
	return hostKinds[code]
}

// UnknownNameError is the error of a name that does not exist, such as a
// host's. It carries the names that do exist, so that the client can
// suggest the nearest (docs/contributing/cli-spec.md 4.3).
type UnknownNameError struct {
	*UserError
	// Name is the name as the user typed it.
	Name string
	// Known holds the names that exist.
	Known []string
	// Flag and Arg say where the user typed Name: in the value of the flag
	// named Flag, or, when Flag is empty, in the argument of the command at
	// index Arg. The zero value is the first argument.
	Flag string
	Arg  int
	// Item is the index of Name in that word, when the word is a list
	// such as a,b (as split at its commas). Zero is its first item.
	Item int
}

func (e *UnknownNameError) Unwrap() error { return e.UserError }

// hostKinds gives each code that a host sends its kind. It holds every code
// of today's helper, and the codes of the isolation spec (cli-spec 5.3),
// which later helpers send. A code takes the kind that the table of
// cli-spec 5.1 gives its meaning, the same kind as the client's own check
// of the same mistake. Every other code is KindFailed (5.1, rule 6). A code
// that is not here is KindFailed, but a test fails on a code of today's
// helper that is missing.
var hostKinds = map[string]Kind{
	// Today's helper.
	"agent_missing":          KindFailed,
	"agent_running":          KindFailed,
	"agent_unpinned":         KindFailed,
	"agent_unsupported_arch": KindFailed,
	"agent_fetch_failed":     KindFailed,
	"agent_not_in_sandbox":   KindFailed,
	"agent_not_found":        KindNotFound,
	"bad_pin":                KindFailed,
	"no_agents":              KindFailed,
	"alerts":                 KindFailed,
	"attach_failed":          KindFailed,
	"bad_base":               KindFailed,
	"bad_door":               KindUsage,
	"bad_folder":             KindFailed,
	"bad_name":               KindUsage,
	"bad_path":               KindUsage,
	"bad_policy":             KindUsage,
	"bad_port":               KindUsage,
	"bad_request":            KindFailed,
	"bad_rule":               KindUsage,
	"bad_secret":             KindUsage,
	"bad_value":              KindUsage,
	"busy":                   KindFailed,
	"cwd_missing":            KindFailed,
	"debug_file":             KindFailed,
	"detached_head":          KindFailed,
	"encode_error":           KindFailed,
	"error":                  KindFailed,
	"events_read":            KindFailed,
	"exec_failed":            KindFailed,
	"exited":                 KindFailed,
	"exiting":                KindFailed,
	"forbidden":              KindRefused,
	"git":                    KindFailed,
	"git_op":                 KindFailed,
	"host_unreadable":        KindFailed,
	"input_overflow":         KindFailed,
	"line_too_long":          KindFailed,
	"lockdown_unreadable":    KindFailed,
	"memory_max":             KindUsage,
	"no_folder":              KindNeedsAnswer,
	"no_git":                 KindFailed,
	"no_recorder":            KindFailed,
	"not_a_repo":             KindFailed,
	"not_found":              KindNotFound,
	"not_walled":             KindFailed,
	"profile":                KindFailed,
	"protocol":               KindFailed,
	"read":                   KindFailed,
	"redact_failed":          KindFailed,
	"response_too_big":       KindFailed,
	"save":                   KindFailed,
	"secrets_failed":         KindFailed,
	"secrets_missing":        KindFailed,
	"session_gone":           KindFailed,
	"session_renamed":        KindFailed,
	"sessions_unreadable":    KindFailed,
	"setup_trust":            KindNeedsAnswer,
	"start_failed":           KindFailed,
	"starting":               KindFailed,
	"stop_failed":            KindFailed,
	"too_big":                KindFailed,
	"unknown_agent":          KindNotFound,
	"unknown_op":             KindFailed,
	"upload":                 KindFailed,
	"usage":                  KindUsage,
	"worktree":               KindFailed,
	"worktree_kept":          KindFailed,
	"write":                  KindFailed,

	// The isolation spec (cli-spec 5.3).
	"wall_floor":               KindRefused,
	"wall_unavailable":         KindFailed,
	"wall_setup":               KindFailed,
	"wall_helper_old":          KindFailed,
	"policy_locked":            KindRefused,
	"policy_denied":            KindRefused,
	"port_not_granted":         KindRefused,
	"layer_missing":            KindNeedsAnswer,
	"grant_wildcard":           KindRefused,
	"grant_idn":                KindRefused,
	"grant_public":             KindRefused,
	"grant_refused":            KindRefused,
	"preset_invalid":           KindUsage,
	"network_unknown_invalid":  KindUsage,
	"network_hold_invalid":     KindUsage,
	"network_ask_open_invalid": KindUsage,
	"network_push_invalid":     KindUsage,
	"model_tools_invalid":      KindUsage,
	"classifier_invalid":       KindUsage,
	"rule_not_found":           KindNotFound,
	"hold_not_found":           KindNotFound,
	"secret_unbound":           KindRefused,
	"keep_refused":             KindRefused,
	"sandbox_stopped":          KindFailed,
	"sandbox_busy":             KindFailed,
	"unpulled":                 KindFailed,
	"unsaved":                  KindFailed,
	"purge_incomplete":         KindFailed,
	"pull_flagged":             KindRefused,
	"pull_too_big":             KindRefused,
	"pulled_limit":             KindFailed,
	"mount_microvm":            KindFailed,
	"digest_mismatch":          KindFailed,
	"judge_unavailable":        KindFailed,
	"ssh_key_kind":             KindUsage,
	"ssh_key_wall":             KindUsage,
	"bad_ssh_key":              KindUsage,
	"host_unknown":             KindUsage,
	"level_below":              KindFailed,
	"runtime_missing":          KindFailed,
	"runtime_fetch_failed":     KindFailed,
	"runtime_too_big":          KindFailed,
	"no_room":                  KindFailed,
	"draining":                 KindRefused,
	"policy_unreached":         KindFailed,
	"hash_mismatch":            KindFailed,
	"secret_store":             KindFailed,
	"git_scope":                KindFailed,
	"git_hooks":                KindFailed,
	"git_timeout":              KindFailed,
	"git_version":              KindFailed,
	"lockdown_confirm":         KindNeedsAnswer,
	"setup_outside":            KindRefused,
	"setup_unreadable":         KindFailed,
	"grant_question":           KindNeedsAnswer,
	"sandbox_file_invalid":     KindRefused,
	"image_bad_layer":          KindFailed,
	"image_root_mismatch":      KindFailed,
	"image_in_use":             KindFailed,
	"sandbox_boot":             KindFailed,
	"agents_disk":              KindFailed,
	"image_moved":              KindRefused,
	"image_signature":          KindRefused,
	"runtime_advisory":         KindRefused,
	"cp_too_big":               KindRefused,
	"cp_path":                  KindRefused,
	"cp_git":                   KindRefused,
	"cp_flagged":               KindRefused,
	"image_secret":             KindRefused,
	"image_flagged":            KindRefused,
	"image_elsewhere":          KindRefused,
	"cp_exists":                KindFailed,
	"rewind_off":               KindFailed,
	"checkpoints_failed":       KindFailed,
	"rewind_failed":            KindFailed,
	"image_exists":             KindFailed,
	"machine_token":            KindFailed,
	"machine_provider":         KindUsage,
	"rewind_unknown":           KindNotFound,
	"launcher_refused":         KindFailed,
	"image_wall":               KindFailed,
	"cp_unwalled":              KindFailed,
	"mount_repo_rw":            KindRefused,
	"image_too_large":          KindRefused,
	"release_age_invalid":      KindUsage,
	"package_level_invalid":    KindUsage,
	"cache_path_invalid":       KindUsage,
	"model_budget_invalid":     KindUsage,
	"upload_budget_invalid":    KindUsage,
	"pull_max_invalid":         KindUsage,
	"feed_unavailable":         KindFailed,
	"env_is_secret":            KindRefused,
	"copy_sensitive":           KindRefused,
	"bad_cpus":                 KindUsage,
	"bad_disk_max":             KindUsage,
	"bad_idle_stop":            KindUsage,
	"bad_env":                  KindUsage,
	"image_missing":            KindFailed,
	"env_missing":              KindUsage,
	"copy_conflict":            KindUsage,
	"seed_conflict":            KindUsage,
	"seed_failed":              KindFailed,
	"seed_too_big":             KindRefused,
	"repo_ambiguous":           KindUsage,
	"repo_not_found":           KindNotFound,
	"sudo_wall":                KindRefused,
	"docker_wall":              KindRefused,
	"docker_missing":           KindFailed,
	"keep_system_wall":         KindRefused,
	"keep_memory_wall":         KindRefused,
	"keep_memory_failed":       KindFailed,
	"memory_kept":              KindFailed,
	"not_running":              KindFailed,
	"memory_snapshot_size":     KindUsage,
	"system_invalid":           KindUsage,
	"secret_not_here":          KindRefused,
	"no_host":                  KindFailed,
	"invite_expired":           KindFailed,
	"invite_unknown":           KindFailed,
	"code_check":               KindUsage,
	"code_version":             KindFailed,
	"host_rule_layer":          KindUsage,
	"fork_unwalled":            KindFailed,
	"fork_failed":              KindFailed,
	"fork_incomplete":          KindFailed,
	"freeze_failed":            KindFailed,
	"danger_refused":           KindRefused,
	"continue_unsupported":     KindUsage,
	"continue_wall":            KindRefused,
	"conversation_not_found":   KindNotFound,
}
