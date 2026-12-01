package schema

// KeymapEntry is one entry in the array returned by `config keymap --json`.
type KeymapEntry struct {
	V       int      `json:"v" jsonschema:"Schema version number (1)."`
	Command string   `json:"command" jsonschema:"Launcher command name."`
	Keys    []string `json:"keys" jsonschema:"Effective key bindings (empty for palette-only commands)."`
}

// ConfigPathResult is the output of `config path --json`.
type ConfigPathResult struct {
	V      int    `json:"v" jsonschema:"Schema version number (1)."`
	Dir    string `json:"dir" jsonschema:"Configuration directory path."`
	Config string `json:"config" jsonschema:"Path to config.toml."`
	Hosts  string `json:"hosts" jsonschema:"Path to hosts.toml."`
}

// ConfigFile records whether one checked configuration file exists.
type ConfigFile struct {
	Path   string `json:"path" jsonschema:"Configuration file path."`
	Exists bool   `json:"exists" jsonschema:"Whether the file exists on disk."`
}

// ConfigFinding describes one problem found by `config check`.
type ConfigFinding struct {
	Path        string   `json:"path" jsonschema:"Configuration file path."`
	Line        int      `json:"line,omitempty" jsonschema:"1-based line number when known."`
	Column      int      `json:"column,omitempty" jsonschema:"1-based column number when known."`
	Severity    string   `json:"severity" jsonschema:"Finding severity: error or warning."`
	Code        string   `json:"code" jsonschema:"Stable finding code."`
	Message     string   `json:"message" jsonschema:"Human-readable problem description."`
	Suggestions []string `json:"suggestions,omitempty" jsonschema:"Closest valid key names for typos."`
}

// ConfigCheckResult is the output of `config check --json`.
type ConfigCheckResult struct {
	V        int             `json:"v" jsonschema:"Schema version number (1)."`
	OK       bool            `json:"ok" jsonschema:"Whether no errors were found."`
	Files    []ConfigFile    `json:"files" jsonschema:"Configuration files inspected."`
	Findings []ConfigFinding `json:"findings" jsonschema:"Errors and warnings found."`
	Layers   []string        `json:"layers" jsonschema:"Active policy layers for the current directory when valid."`
}

// SecretSetResult is the output of `secret set --json`.
type SecretSetResult struct {
	V        int    `json:"v" jsonschema:"Schema version number (1)."`
	Name     string `json:"name" jsonschema:"Configured secret environment variable name."`
	Backend  string `json:"backend" jsonschema:"OS keychain backend used to store the secret."`
	Service  string `json:"service" jsonschema:"Keychain service label."`
	Account  string `json:"account" jsonschema:"Keychain account label."`
	Command  string `json:"command" jsonschema:"Lookup command written to [secrets] in config.toml."`
	Config   string `json:"config" jsonschema:"Abbreviated path to config.toml."`
	ConfigOK bool   `json:"config_ok" jsonschema:"Whether config check passed after writing the entry."`
}
