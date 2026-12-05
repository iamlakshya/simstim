package schema

// UpgradeResult is the structured output of `upgrade --json`.
type UpgradeResult struct {
	V              int           `json:"v"`
	DryRun         bool          `json:"dry_run,omitempty"`
	CurrentVersion string        `json:"current_version"`
	TargetVersion  string        `json:"target_version"`
	TargetTag      string        `json:"target_tag"`
	Action         string        `json:"action"`
	BinaryPath     string        `json:"binary_path,omitempty"`
	ManagedBy      string        `json:"managed_by,omitempty"`
	Helper         string        `json:"helper,omitempty"`
	Verified       bool          `json:"verified,omitempty"`
	Hosts          []UpgradeHost `json:"hosts"`
}

// UpgradeHost describes one saved host's helper status checked during `upgrade`.
type UpgradeHost struct {
	Host      string `json:"host"`
	Installed string `json:"installed,omitempty"`
	Wanted    string `json:"wanted,omitempty"`
	Status    string `json:"status"`
	Command   string `json:"command,omitempty"`
	Error     string `json:"error,omitempty"`
}
