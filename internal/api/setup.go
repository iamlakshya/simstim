package api

// Setup values in NewArgs: run the repository's setup script, or skip it.
const (
	SetupRun  = "run"
	SetupSkip = "skip"
)

// CodeSetupTrust is the error code of a new session whose repository has a
// setup script that the user has neither refused on this host nor trusted
// with its current content. The error's data is a SetupQuestion.
const CodeSetupTrust = "setup_trust"

// CodeSetupOutside is the error code of a new session whose repository's
// setup or resume script leaves the repository through a symlink, so it
// cannot run.
const CodeSetupOutside = "setup_outside"

// CodeSetupUnreadable is the error code of a new session whose repository's
// setup, resume or stop script is executable but cannot be read, so its
// content cannot be checked.
const CodeSetupUnreadable = "setup_unreadable"

// CodeGrantQuestion is the error code of a new session whose repository's
// .<name>/sandbox.toml proposes network grants that the user has not answered
// for this file's SHA-256 on this host (spec 8.5). The error's data is a
// GrantQuestion.
const CodeGrantQuestion = "grant_question"

// CodeSandboxFileInvalid is the error code of a new session whose repository's
// .<name>/sandbox.toml cannot be read safely, contains disallowed tables or
// keys, or holds invalid values (spec 8.5).
const CodeSandboxFileInvalid = "sandbox_file_invalid"

// SetupQuestion asks the user whether a repository's setup script may run.
type SetupQuestion struct {
	// Repo is the repository on the host: its main folder, which its
	// worktrees share. The answer is kept by host and Repo.
	Repo string `json:"repo"`
	// Script is the script that would run.
	Script string `json:"script"`
	// Hash is the setup hash of the repository's scripts: a yes holds for
	// this content only. The client starts again with it in
	// NewArgs.SetupHashes. An older helper sends none.
	Hash string `json:"hash,omitempty"`
	// Kept says where a worktree that this start made, and could not
	// remove before it asked, stays on the host, and how to remove it.
	Kept string `json:"kept,omitempty"`
	// Walled is true when the setup script will run inside the session's
	// sandbox wall as user agent under the session's egress policy.
	Walled bool `json:"walled,omitempty"`
}

// GrantQuestion asks the user whether proposed network grants from a
// repository's .<name>/sandbox.toml may apply to sessions in that repository
// (spec 8.5).
type GrantQuestion struct {
	// Repo is the repository on the host: its main folder, which its
	// worktrees share. The answer is kept by host and Repo.
	Repo string `json:"repo"`
	// File is the path to .<name>/sandbox.toml in the repository.
	File string `json:"file"`
	// Hash is the lowercase hex SHA-256 of the file's exact bytes.
	Hash string `json:"hash"`
	// Allow lists the proposed network.allow entries from the file.
	Allow []string `json:"allow"`
	// Notes lists informational notes from reading the file, such as ignored
	// loosening settings.
	Notes []string `json:"notes,omitempty"`
	// Kept says where a worktree that this start made, and could not
	// remove before it asked, stays on the host, and how to remove it.
	Kept string `json:"kept,omitempty"`
	// Walled is true when the setup script will run inside the session's
	// sandbox wall as user agent under the session's egress policy.
	Walled bool `json:"walled,omitempty"`
}

// GrantRecord holds a user's remembered answers for one repository's
// .<name>/sandbox.toml, bound to its SHA-256 (spec 8.5).
type GrantRecord struct {
	Hash    string          `json:"hash"`
	Answers map[string]bool `json:"answers"`
}

// RepoSandboxFile carries the raw bytes and SHA-256 of .<name>/sandbox.toml
// read from a seeded or mirrored repository root on the laptop (spec 8.5,
// decision 0061). The host re-hashes, validates and narrows from these bytes
// with the same code used for a host working tree.
type RepoSandboxFile struct {
	Repo   string `json:"repo,omitempty"`
	Bytes  []byte `json:"bytes,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// RepoSetupScripts describes a repository's .<name>/setup, resume and stop
// scripts inspected safely under os.OpenRoot for a seeded or mirrored walled
// session (spec 19.2, decision 0067). ErrorCode, ErrorScript and ErrorMessage
// carry any lazy setup_outside or setup_unreadable finding so --no-setup-script
// and remembered refusals still decide before failing the start.
type RepoSetupScripts struct {
	Repo         string `json:"repo,omitempty"`
	SeedName     string `json:"seed_name,omitempty"`
	Hash         string `json:"hash,omitempty"`
	HasSetup     bool   `json:"has_setup,omitempty"`
	HasResume    bool   `json:"has_resume,omitempty"`
	HasStop      bool   `json:"has_stop,omitempty"`
	SetupSHA256  string `json:"setup_sha256,omitempty"`
	ResumeSHA256 string `json:"resume_sha256,omitempty"`
	ErrorCode    string `json:"error_code,omitempty"`
	ErrorScript  string `json:"error_script,omitempty"`
	ErrorMessage string `json:"error_message,omitempty"`
}
