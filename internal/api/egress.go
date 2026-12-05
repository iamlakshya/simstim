package api

const (
	// GatewayPathPrefix is the URL prefix served by the egress model gateway on
	// the guest's loopback HTTP proxy (for example http://127.0.0.1:3128/gw/anthropic).
	GatewayPathPrefix = "/gw/"

	// AuthFormatCodexChatGPT identifies Codex's ChatGPT OAuth bundle (~/.codex/auth.json).
	AuthFormatCodexChatGPT = "codex-chatgpt"
)

// EgressStreamHeader is the JSON header carried on each KindEgress link stream.
type EgressStreamHeader struct {
	Via  string `json:"via,omitempty"`  // "explicit" (default) or "transparent"
	Host string `json:"host,omitempty"` // transparent mode destination host or synthetic IP
	Port int    `json:"port,omitempty"` // transparent mode destination port
}
