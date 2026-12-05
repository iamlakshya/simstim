package api

// DeleteArgs asks the host to stop and remove a session (OpDelete).
// When Name is non-nil (including a pointer to ""), the host refuses the delete
// if the session has been renamed since the user confirmed it.
type DeleteArgs struct {
	ID   string  `json:"id"`
	Name *string `json:"name,omitempty"`
}

// RenameArgs changes a session's display name (OpRename).
type RenameArgs struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// RenameResult reports the new name saved for a session (OpRename).
type RenameResult struct {
	Name string `json:"name"`
}

// PeekArgs asks for the newest output bytes of a session (OpPeek).
type PeekArgs struct {
	ID    string `json:"id"`
	Bytes int    `json:"bytes"`
}

// PeekResult holds the newest output bytes and terminal dimensions of a session
// (OpPeek).
type PeekResult struct {
	Data  []byte `json:"data"`
	Start int64  `json:"start,omitempty"`
	Cols  int    `json:"cols"`
	Rows  int    `json:"rows"`
}

// SendArgs types text into a running session without attaching (OpSend).
type SendArgs struct {
	ID    string `json:"id"`
	Text  string `json:"text"`
	Enter bool   `json:"enter"`
}

// SendResult reports how many bytes were written to the session PTY (OpSend).
type SendResult struct {
	Bytes int `json:"bytes"`
}

// PortsArgs asks for the TCP ports a session's processes listen on (OpPorts).
type PortsArgs struct {
	ID string `json:"id"`
}

// FoldersArgs asks the host to complete a folder prefix and suggest recent
// folders and repositories (OpFolders).
type FoldersArgs struct {
	Prefix string `json:"prefix"`
	Limit  int    `json:"limit"`
}

// RestoreArgs asks the host to start again sessions stopped by a reboot, or
// with All, stopped sessions as well (OpRestore).
type RestoreArgs struct {
	All bool `json:"all"`
}

// SandboxProbeArgs configures the read-only host capability probe
// (OpSandboxProbe).
type SandboxProbeArgs struct {
	ReleaseURL string `json:"release_url,omitempty"`
}

// ArmArgs sends in-memory bound secret and SSH-key values to a running walled
// session's supervisor (OpArm). The host never writes the values to disk.
type ArmArgs struct {
	ID      string            `json:"id"`
	Secrets map[string]Secret `json:"secrets"`
}

// ArmResult reports which secret or SSH-key names were armed (OpArm).
type ArmResult struct {
	Armed []string `json:"armed"`
}

// AlertsOffResult reports whether removing the host's alerts file deleted an
// existing file (OpAlertsOff).
type AlertsOffResult struct {
	Removed bool `json:"removed"`
}

// OKResult is the acknowledgement returned by bridge mutations that carry no
// further fields (OpCopyApply, OpMirrorRefresh, OpPulled).
type OKResult struct {
	OK bool `json:"ok"`
}
