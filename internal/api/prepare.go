package api

// FeaturePrepare is advertised by host helpers that support the
// sandbox.prepare test boot (isolation spec 14.3).
const FeaturePrepare = "sandbox.prepare"

// CodeSandboxBoot is the error code returned when sandbox.prepare's test boot
// fails or times out (isolation spec 9.3, 14.3).
const CodeSandboxBoot = "sandbox_boot"

// PrepareArgs configures a sandbox.prepare test boot (isolation spec 14.3).
type PrepareArgs struct {
	// Level optionally requests a specific wall level ("process", "gvisor",
	// "microvm" or "none"). Empty uses the strongest level the host probes now.
	Level string `json:"level,omitempty"`
	// Image optionally overrides the OCI image reference for the test boot.
	// Empty uses the default image when the wall level needs one.
	Image string `json:"image,omitempty"`
}

// PrepareResult is the answer to sandbox.prepare (isolation spec 14.3).
type PrepareResult struct {
	Level    string `json:"level"`
	Driver   string `json:"driver,omitempty"`
	BootMS   int64  `json:"boot_ms"`
	Runtime  string `json:"runtime,omitempty"`
	Arch     string `json:"arch,omitempty"`
	MemTotal int64  `json:"mem_total,omitempty"`
	Skipped  bool   `json:"skipped,omitempty"`
}
