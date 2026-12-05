package schema

// PolicyLogDetail holds structured, redacted event fields for `policy log --json`
// and `policy log --follow --json` (CLI spec 7.2). It never holds raw JSON text
// or secret values.
type PolicyLogDetail struct {
	Decision          string      `json:"decision,omitempty" jsonschema:"Outcome or policy decision such as allow, allow-unknown, deny, error, refuse, grant, revoke, held, armed, exposed or sign."`
	Kind              string      `json:"kind,omitempty" jsonschema:"Traffic kind for network events: net or dns."`
	Host              string      `json:"host,omitempty" jsonschema:"Destination hostname or IP address."`
	Port              int         `json:"port,omitempty" jsonschema:"Destination or forwarded TCP port number."`
	Mode              string      `json:"mode,omitempty" jsonschema:"Handling mode such as splice, intercept, http, gateway, dns, synthetic, real or stopped."`
	Method            string      `json:"method,omitempty" jsonschema:"HTTP request method such as CONNECT, GET or POST."`
	Path              string      `json:"path,omitempty" jsonschema:"Redacted HTTP request path with query strings stripped."`
	Status            int         `json:"status,omitempty" jsonschema:"HTTP response status code."`
	Rule              string      `json:"rule,omitempty" jsonschema:"Matching policy rule or gate such as preset:open, range, service:receive_pack, gate:age or model_budget."`
	Reason            string      `json:"reason,omitempty" jsonschema:"Human-readable explanation for a denial, stop, downgrade or error."`
	Target            string      `json:"target,omitempty" jsonschema:"Rule target or repository for policy mutation events."`
	HoldID            string      `json:"hold_id,omitempty" jsonschema:"Held request identifier for hold decisions and refusals."`
	Secret            string      `json:"secret,omitempty" jsonschema:"Secret name associated with the request (never its value)."`
	Secrets           []string    `json:"secrets,omitempty" jsonschema:"Secret names listed on an exposure event (never values)."`
	Routes            int         `json:"routes,omitempty" jsonschema:"Number of armed bound-secret gateway routes."`
	Route             string      `json:"route,omitempty" jsonschema:"Named gateway route for a host subscription."`
	Subscription      string      `json:"subscription,omitempty" jsonschema:"Subscription mode for an armed gateway route."`
	Minted            int         `json:"minted,omitempty" jsonschema:"Number of minted credentials redacted from an upstream response."`
	UpBytes           int64       `json:"up_bytes,omitempty" jsonschema:"Bytes sent upstream."`
	DownBytes         int64       `json:"down_bytes,omitempty" jsonschema:"Bytes received downstream."`
	Tokens            *TokenUsage `json:"tokens,omitempty" jsonschema:"Model API token counts for gateway requests."`
	UsageKind         string      `json:"usage_kind,omitempty" jsonschema:"How token counts were obtained: reported or estimate."`
	BudgetUsedBytes   int64       `json:"budget_used_bytes,omitempty" jsonschema:"Upload budget bytes used when the upload budget denied a request."`
	BudgetLimitBytes  int64       `json:"budget_limit_bytes,omitempty" jsonschema:"Configured upload budget cap in bytes."`
	BudgetUsedTokens  int64       `json:"budget_used_tokens,omitempty" jsonschema:"Model token budget used when the model budget denied a request."`
	BudgetLimitTokens int64       `json:"budget_limit_tokens,omitempty" jsonschema:"Configured model token budget cap."`
	Empty             *bool       `json:"empty,omitempty" jsonschema:"Whether a pulled git bundle contained no new commits."`
	SizeBytes         int64       `json:"size_bytes,omitempty" jsonschema:"Pulled git bundle size in bytes."`
	Head              string      `json:"head,omitempty" jsonschema:"Short git HEAD commit hash recorded for a pull."`
	Repos             []string    `json:"repos,omitempty" jsonschema:"Repositories marked as pulled."`
	Key               string      `json:"key,omitempty" jsonschema:"SSH key name for ssh_key_armed or ssh_sign."`
	Fingerprint       string      `json:"fingerprint,omitempty" jsonschema:"SHA-256 fingerprint of the SSH key."`
	Algorithm         string      `json:"algorithm,omitempty" jsonschema:"SSH signature algorithm used by ssh_sign."`
	HostKey           string      `json:"host_key,omitempty" jsonschema:"Bound remote SSH host key fingerprint."`
	HostKeyType       string      `json:"host_key_type,omitempty" jsonschema:"Bound remote SSH host key type."`
	Command           string      `json:"command,omitempty" jsonschema:"Command or program run on exec or exec_open."`
	Agent             string      `json:"agent,omitempty" jsonschema:"Child agent kind started by spawn."`
	File              string      `json:"file,omitempty" jsonschema:"Uploaded file name recorded by upload."`
	Children          []string    `json:"children,omitempty" jsonschema:"Child session IDs created by fork."`
	Name              string      `json:"name,omitempty" jsonschema:"New session name recorded by rename."`
	Direction         string      `json:"direction,omitempty" jsonschema:"Stream direction of a refused protocol frame."`
	FrameType         string      `json:"frame_type,omitempty" jsonschema:"Hex type byte of a refused protocol frame."`
	Message           string      `json:"message,omitempty" jsonschema:"Plain text fallback detail for unrecognised legacy entries."`
}

// PolicyLogEntry is one trusted audit log record returned by `policy log --json`
// and `policy log --follow --json`.
type PolicyLogEntry struct {
	V        int              `json:"v" jsonschema:"Schema version number (1)."`
	Time     string           `json:"time" jsonschema:"RFC 3339 timestamp of the audit event."`
	Event    string           `json:"event" jsonschema:"Audit event name."`
	Door     string           `json:"door,omitempty" jsonschema:"Policy door category."`
	Session  string           `json:"session" jsonschema:"Session identifier."`
	Wall     string           `json:"wall,omitempty" jsonschema:"Sandbox wall level."`
	Driver   string           `json:"driver,omitempty" jsonschema:"Wall driver name."`
	Detail   *PolicyLogDetail `json:"detail,omitempty" jsonschema:"Structured, redacted event detail object."`
	ExitCode *int             `json:"exit_code,omitempty" jsonschema:"Process exit code when applicable."`
	Signal   string           `json:"signal,omitempty" jsonschema:"Terminating signal name."`
	OOM      bool             `json:"oom,omitempty" jsonschema:"Whether an OOM kill occurred."`
}
