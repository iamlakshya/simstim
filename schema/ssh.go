package schema

// SSHConfigResult is the output of `ssh-config --json`.
type SSHConfigResult struct {
	V              int    `json:"v" jsonschema:"Schema version number (1)."`
	Action         string `json:"action" jsonschema:"Operation performed: written or removed."`
	ConfigPath     string `json:"config_path,omitempty" jsonschema:"Path to the generated SSH config file."`
	KnownHostsPath string `json:"known_hosts_path,omitempty" jsonschema:"Path to the generated SSH known_hosts file."`
	UserConfigPath string `json:"user_config_path,omitempty" jsonschema:"Path to the user's ~/.ssh/config file."`
	IncludeLine    string `json:"include_line,omitempty" jsonschema:"Include directive for ~/.ssh/config."`
	IncludeAdded   bool   `json:"include_added,omitempty" jsonschema:"Whether the Include line was newly added to ~/.ssh/config."`
	IncludePresent bool   `json:"include_present,omitempty" jsonschema:"Whether ~/.ssh/config includes the generated SSH config."`
	RemovedInclude bool   `json:"removed_include,omitempty" jsonschema:"Whether the Include line was removed from ~/.ssh/config."`
	RemovedDir     bool   `json:"removed_dir,omitempty" jsonschema:"Whether the generated SSH config folder was removed."`
}
