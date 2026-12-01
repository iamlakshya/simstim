package schema

import "time"

// DebugStartResult is the output of `debug start --json`.
type DebugStartResult struct {
	V          int        `json:"v" jsonschema:"Schema version number (1)."`
	Host       string     `json:"host" jsonschema:"Saved host name."`
	ID         string     `json:"id" jsonschema:"Immutable session identifier."`
	Address    string     `json:"address" jsonschema:"Stable session address in host/id form."`
	Session    string     `json:"session,omitempty" jsonschema:"Human-readable session name."`
	Categories []string   `json:"categories" jsonschema:"Host debug categories enabled."`
	UntilAt    *time.Time `json:"until_at,omitempty" jsonschema:"UTC timestamp when session debugging turns off automatically."`
	File       string     `json:"file,omitempty" jsonschema:"Path to the debug record file on the host."`
}

// DebugStopResult is the output of `debug stop --json`.
type DebugStopResult struct {
	V       int    `json:"v" jsonschema:"Schema version number (1)."`
	Host    string `json:"host" jsonschema:"Saved host name."`
	ID      string `json:"id" jsonschema:"Immutable session identifier."`
	Address string `json:"address" jsonschema:"Stable session address in host/id form."`
	Session string `json:"session,omitempty" jsonschema:"Human-readable session name."`
	Stopped bool   `json:"stopped" jsonschema:"Whether debugging was active and has now been stopped."`
	File    string `json:"file,omitempty" jsonschema:"Path to the debug record file on the host."`
}

// DebugSaveResult is the output of `debug save --json`.
type DebugSaveResult struct {
	V         int    `json:"v" jsonschema:"Schema version number (1)."`
	Host      string `json:"host" jsonschema:"Saved host name."`
	ID        string `json:"id" jsonschema:"Immutable session identifier."`
	Address   string `json:"address" jsonschema:"Stable session address in host/id form."`
	Session   string `json:"session,omitempty" jsonschema:"Human-readable session name."`
	Path      string `json:"path" jsonschema:"Path to the saved execution trace file on the host."`
	SizeBytes int64  `json:"size_bytes" jsonschema:"Size of the saved file in bytes."`
}

// DebugProfileResult is the output of `debug profile --json`.
type DebugProfileResult struct {
	V         int    `json:"v" jsonschema:"Schema version number (1)."`
	Host      string `json:"host" jsonschema:"Saved host name."`
	ID        string `json:"id" jsonschema:"Immutable session identifier."`
	Address   string `json:"address" jsonschema:"Stable session address in host/id form."`
	Session   string `json:"session,omitempty" jsonschema:"Human-readable session name."`
	Kind      string `json:"kind" jsonschema:"Profile kind: cpu, heap or goroutine."`
	DurationS int    `json:"duration_s,omitempty" jsonschema:"CPU profile duration in seconds."`
	Path      string `json:"path" jsonschema:"Path to the profile file on the host."`
	SizeBytes int64  `json:"size_bytes" jsonschema:"Size of the profile file in bytes."`
}

// DebugBundleFile describes one file inside a debug bundle archive.
type DebugBundleFile struct {
	Name      string `json:"name" jsonschema:"Path of the file inside the archive."`
	SizeBytes int64  `json:"size_bytes" jsonschema:"Uncompressed file size in bytes."`
}

// DebugBundleCount reports how many private values of one kind were replaced.
type DebugBundleCount struct {
	Kind  string `json:"kind" jsonschema:"Category of private value replaced."`
	Count int    `json:"count" jsonschema:"Number of replaced values of this kind."`
}

// DebugBundleLeft describes a file excluded from a debug bundle archive.
type DebugBundleLeft struct {
	Name string `json:"name" jsonschema:"Archive path of the omitted file."`
	From string `json:"from,omitempty" jsonschema:"Local source path when distinct from name."`
	Why  string `json:"why" jsonschema:"Reason the file was left out."`
}

// DebugBundleResult is the output of `debug bundle --json`.
type DebugBundleResult struct {
	V               int                `json:"v" jsonschema:"Schema version number (1)."`
	Path            string             `json:"path" jsonschema:"Path to the written .tar.gz debug bundle."`
	SizeBytes       int64              `json:"size_bytes" jsonschema:"Archive size in bytes."`
	OverGitHubLimit bool               `json:"over_github_limit,omitempty" jsonschema:"Whether the archive exceeds GitHub's 25 MB attachment limit."`
	Files           []DebugBundleFile  `json:"files" jsonschema:"Files included in the archive."`
	Replaced        []DebugBundleCount `json:"replaced" jsonschema:"Counts of private values replaced inside the archive."`
	LeftOut         []DebugBundleLeft  `json:"left_out,omitempty" jsonschema:"Files excluded from the archive."`
	Notes           []string           `json:"notes,omitempty" jsonschema:"Host notes on items that could not be gathered."`
}
