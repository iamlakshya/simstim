package schema

// TailscalePath reports whether local Tailscale reaches a tailnet peer
// directly over UDP or through a DERP relay.
type TailscalePath struct {
	Mode  string `json:"mode" jsonschema:"Tailscale peer mode: direct, relayed or unknown."`
	Relay string `json:"relay,omitempty" jsonschema:"DERP relay code when relayed."`
	Peer  string `json:"peer,omitempty" jsonschema:"Matched Tailscale peer DNS or host name."`
}

// LinkPath describes how the client reaches a host, combining `ssh -G` with
// local `tailscale status --json` when applicable.
type LinkPath struct {
	Kind      string         `json:"kind" jsonschema:"Route kind such as direct, jump, proxy_command, tailnet or machine provider."`
	Summary   string         `json:"summary" jsonschema:"Human-readable summary of the resolved link path."`
	Hostname  string         `json:"hostname,omitempty" jsonschema:"Resolved SSH destination host name or address."`
	ProxyJump []string       `json:"proxy_jump,omitempty" jsonschema:"Ordered ProxyJump hops when kind is jump."`
	ProxyTool string         `json:"proxy_tool,omitempty" jsonschema:"Recognised ProxyCommand tool such as iap, ssm, cloudflared or tailscale."`
	ProxyBin  string         `json:"proxy_bin,omitempty" jsonschema:"Base executable name of the ProxyCommand."`
	Tailscale *TailscalePath `json:"tailscale,omitempty" jsonschema:"Tailscale direct vs relayed peer details when available."`
}

// LinkSamples summarises multi-ping bridge round-trip latency and loss.
type LinkSamples struct {
	Sent     int     `json:"sent" jsonschema:"Number of bridge pings sent."`
	Received int     `json:"received" jsonschema:"Number of bridge pings answered."`
	Lost     int     `json:"lost" jsonschema:"Number of bridge pings that timed out or failed."`
	LossPct  float64 `json:"loss_percent" jsonschema:"Percentage of lost pings."`
	MinMS    int64   `json:"min_ms" jsonschema:"Minimum round-trip time in milliseconds."`
	MedianMS int64   `json:"median_ms" jsonschema:"Median round-trip time in milliseconds."`
	P95MS    int64   `json:"p95_ms" jsonschema:"95th percentile round-trip time in milliseconds."`
	MaxMS    int64   `json:"max_ms" jsonschema:"Maximum round-trip time in milliseconds."`
	JitterMS int64   `json:"jitter_ms" jsonschema:"Tail jitter (p95 minus median) in milliseconds."`
}

// LinkSpeed records a timed upload over the host transport.
type LinkSpeed struct {
	Bytes      int64   `json:"bytes" jsonschema:"Number of non-compressible bytes uploaded."`
	DurationMS int64   `json:"duration_ms" jsonschema:"Upload duration in milliseconds."`
	Mbps       float64 `json:"mbps" jsonschema:"Measured upload throughput in megabits per second."`
	MiBPerSec  float64 `json:"mib_per_sec" jsonschema:"Measured upload throughput in mebibytes per second."`
}

// LinkVerdict summarises link health with an optional actionable next step.
type LinkVerdict struct {
	Status  string `json:"status" jsonschema:"Overall link status: good, warn or poor."`
	Summary string `json:"summary" jsonschema:"Short summary of link quality."`
	Try     string `json:"try,omitempty" jsonschema:"Suggested next step when something is wrong."`
}

// HostTestResult is the output of `host test --json`.
type HostTestResult struct {
	V           int          `json:"v" jsonschema:"Schema version number (1)."`
	ConnectMS   int64        `json:"connect_ms" jsonschema:"Time to establish the connection in milliseconds."`
	Host        string       `json:"host" jsonschema:"Saved host name."`
	RoundTripMS int64        `json:"round_trip_ms" jsonschema:"Bridge round-trip time in milliseconds."`
	Path        *LinkPath    `json:"path,omitempty" jsonschema:"Resolved SSH or machine transport path."`
	Samples     *LinkSamples `json:"samples,omitempty" jsonschema:"Multi-ping latency and loss summary when --samples is used."`
	Upload      *LinkSpeed   `json:"upload,omitempty" jsonschema:"Timed upload throughput when --speed is used."`
	Verdict     *LinkVerdict `json:"verdict,omitempty" jsonschema:"Prioritised link health verdict and optional next step."`
}
