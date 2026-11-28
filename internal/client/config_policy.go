package client

// PolicyLayer holds per-profile or per-repository sandbox and network overrides
// in config.toml ([profiles.<name>] and [repos."<name>"]).
type PolicyLayer struct {
	Sandbox PolicySandbox `toml:"sandbox,omitempty"`
	Network PolicyNetwork `toml:"network,omitempty"`
}

// PolicySandbox holds sandbox fields allowed in a profile or repository layer.
type PolicySandbox struct {
	Preset          string            `toml:"preset,omitempty"`
	Profile         string            `toml:"profile,omitempty"`
	Wall            string            `toml:"wall,omitempty"`
	PackageManagers string            `toml:"package_managers,omitempty"`
	CPUs            int               `toml:"cpus,omitempty"`
	Memory          string            `toml:"memory,omitempty"`
	DiskMax         string            `toml:"disk_max,omitempty"`
	Env             map[string]string `toml:"env,omitempty"`
	KeepCaches      *bool             `toml:"keep_caches,omitempty"`
	Caches          []string          `toml:"caches,omitempty"`
	CopyIn          []string          `toml:"copy_in,omitempty"`
	CopyMax         string            `toml:"copy_max,omitempty"`
	SeedMax         string            `toml:"seed_max,omitempty"`
	Image           string            `toml:"image,omitempty"`
	System          string            `toml:"system,omitempty"`
	Sudo            bool              `toml:"sudo,omitempty"`
	Docker          bool              `toml:"docker,omitempty"`
	Shell           string            `toml:"shell,omitempty"`
	Keep            []string          `toml:"keep,omitempty"`
	PullMax         string            `toml:"pull_max,omitempty"`
}

// PolicyNetwork holds network fields allowed in a profile or repository layer.
type PolicyNetwork struct {
	Allow         []string `toml:"allow,omitempty"`
	Deny          []string `toml:"deny,omitempty"`
	Unknown       string   `toml:"unknown,omitempty"`
	Hold          string   `toml:"hold,omitempty"`
	AskOpen       string   `toml:"ask_open,omitempty"`
	MinReleaseAge string   `toml:"min_release_age,omitempty"`
	ModelBudget   int64    `toml:"model_budget,omitempty"`
	UploadBudget  string   `toml:"upload_budget,omitempty"`
}
