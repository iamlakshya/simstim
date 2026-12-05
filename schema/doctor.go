package schema

// TerminalCapability describes one probed terminal capability from
// `doctor terminal`.
type TerminalCapability struct {
	ID     string `json:"id" jsonschema:"Stable capability identifier."`
	Name   string `json:"name" jsonschema:"Human-readable capability name."`
	OK     bool   `json:"ok" jsonschema:"Whether the capability is supported."`
	Detail string `json:"detail,omitempty" jsonschema:"Capability detail or detected value."`
}

// DoctorTerminalResult is the output of `doctor terminal --json`.
type DoctorTerminalResult struct {
	V            int                  `json:"v" jsonschema:"Schema version number (1)."`
	Terminal     string               `json:"terminal,omitempty" jsonschema:"Detected terminal name and version from XTVERSION or TERM_PROGRAM."`
	XTVersion    bool                 `json:"xtversion" jsonschema:"Whether the terminal answered XTVERSION."`
	Advisories   []string             `json:"advisories,omitempty" jsonschema:"Known terminal security advisory IDs matching XTVERSION."`
	Term         string               `json:"term,omitempty" jsonschema:"Value of the TERM environment variable."`
	Colorterm    string               `json:"colorterm,omitempty" jsonschema:"Value of the COLORTERM environment variable."`
	Background   string               `json:"background,omitempty" jsonschema:"Detected terminal background colour in rgb:... form."`
	Capabilities []TerminalCapability `json:"capabilities" jsonschema:"Individual terminal capability probe results."`
}

// DoctorKeyEvent is one compact JSON object line streamed by `doctor keys --json`.
type DoctorKeyEvent struct {
	V       int    `json:"v" jsonschema:"Schema version number (1)."`
	Kind    string `json:"kind" jsonschema:"Input event kind: key, detach, image_paste or paste."`
	Quoted  string `json:"quoted" jsonschema:"Go-quoted representation of the raw bytes received."`
	Hex     string `json:"hex" jsonschema:"Lower-case hexadecimal encoding of the raw bytes received."`
	Text    string `json:"text,omitempty" jsonschema:"UTF-8 text of the raw bytes when valid UTF-8."`
	Release bool   `json:"release,omitempty" jsonschema:"Whether the event is a key-release event for a matched shortcut."`
}
