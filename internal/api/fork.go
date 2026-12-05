package api

import "encoding/json"

// FeatureFork is the bridge and supervisor feature flag for session forking
// (isolation spec 6.5 and 10.5).
const FeatureFork = "fork"

// ForkArgs asks a host to copy a walled session into one or more new sessions
// (isolation spec 6.5).
type ForkArgs struct {
	ID      string            `json:"id"`
	Count   int               `json:"count,omitempty"`
	Name    string            `json:"name,omitempty"`
	Secrets map[string]Secret `json:"secrets,omitempty"`
	// MemoryMax caps each child's memory in bytes. 0 inherits the source
	// session's limit; MemoryAuto (< 0) resets to the host/agent auto default.
	MemoryMax int64 `json:"memory_max,omitempty"`
	// CPUs caps each child's CPUs. 0 inherits the source session's limit;
	// CPUsAuto (< 0) resets to the agent default.
	CPUs int `json:"cpus,omitempty"`
}

// ForkError describes a per-child refusal or start failure during a multi-copy
// fork (for example no_room when one child does not fit through admission).
type ForkError struct {
	Code    string          `json:"code"`
	Message string          `json:"message"`
	Hint    string          `json:"hint,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// ForkItem is one requested child of a fork operation: either its started
// session row or the error that prevented it from starting.
type ForkItem struct {
	Name    string       `json:"name"`
	Session *SessionInfo `json:"session,omitempty"`
	Error   *ForkError   `json:"error,omitempty"`
}

// ForkResult reports the source session and every child requested by fork.
type ForkResult struct {
	Source     string     `json:"source"`
	SourceName string     `json:"source_name,omitempty"`
	Children   []ForkItem `json:"children"`
}
