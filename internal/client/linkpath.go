package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	tailscaleStatusTimeout  = 5 * time.Second
	tailscaleStatusMaxBytes = 4 << 20
)

// TailscalePath reports whether local Tailscale reaches a tailnet peer
// directly over UDP or through a DERP relay.
type TailscalePath struct {
	Mode  string `json:"mode"`
	Relay string `json:"relay,omitempty"`
	Peer  string `json:"peer,omitempty"`
}

// LinkPath describes how the client reaches a host, combining `ssh -G` with
// local `tailscale status --json` when applicable (decision 0067, DX 9).
type LinkPath struct {
	Kind      string         `json:"kind"`
	Summary   string         `json:"summary"`
	Hostname  string         `json:"hostname,omitempty"`
	ProxyJump []string       `json:"proxy_jump,omitempty"`
	ProxyTool string         `json:"proxy_tool,omitempty"`
	ProxyBin  string         `json:"proxy_bin,omitempty"`
	Tailscale *TailscalePath `json:"tailscale,omitempty"`
}

// tailscaleStatusFunc runs `tailscale status --json`. Tests may replace it.
var tailscaleStatusFunc = runTailscaleStatus

// ResolveLinkPath inspects how the client reaches h using local `ssh -G` and,
// for Tailscale routes, local `tailscale status --json` when installed. It
// never makes a network connection and returns an empty LinkPath if inspection
// is unavailable.
func ResolveLinkPath(ctx context.Context, h Host) LinkPath {
	if h.SSH == "" || (h.Machine != nil && h.Machine.Provider != "lima") {
		if h.Machine != nil && strings.TrimSpace(h.Machine.Provider) != "" {
			p := CleanLine(strings.TrimSpace(h.Machine.Provider))
			return LinkPath{Kind: p, Summary: p}
		}
		return LinkPath{}
	}
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	vals, err := NewSSH(sctx, h, false).ConfigValues(sctx)
	cancel()
	if err != nil {
		return LinkPath{}
	}
	lp := LinkPathFromConfig(vals)
	if lp.Kind == RouteTailnet || lp.ProxyTool == "tailscale" {
		if ts := lookupTailscalePeer(ctx, lp.Hostname); ts != nil {
			lp.Tailscale = ts
			lp.Summary = formatLinkPathSummary(lp)
		}
	}
	return lp
}

// LinkPathFromConfig builds a LinkPath from parsed `ssh -G` configuration.
func LinkPathFromConfig(vals map[string][]string) LinkPath {
	r := RouteFromConfig(vals)
	if r.Kind == "" {
		return LinkPath{}
	}
	lp := LinkPath{
		Kind:     r.Kind,
		Hostname: CleanLine(firstSSHValue(vals["hostname"])),
	}
	if r.Kind == RouteJump {
		lp.ProxyJump = parseProxyJumpChain(r.Via)
	}
	if rawProxy := firstActiveSSHValue(vals["proxycommand"]); rawProxy != "" && r.Kind == RouteProxyCommand {
		lp.ProxyTool, lp.ProxyBin = classifyProxyCommand(rawProxy)
	}
	lp.Summary = formatLinkPathSummary(lp)
	return lp
}

func parseProxyJumpChain(via string) []string {
	var hops []string
	for _, part := range strings.Split(via, ",") {
		if h := CleanLine(strings.TrimSpace(part)); h != "" {
			hops = append(hops, h)
		}
	}
	return hops
}

func classifyProxyCommand(raw string) (tool, bin string) {
	fields := strings.Fields(raw)
	if len(fields) > 0 {
		base := filepath.Base(strings.Trim(fields[0], `"'`))
		bin = CleanLine(base)
	}
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, "start-iap-tunnel") || (strings.Contains(lower, "gcloud") && strings.Contains(lower, "iap")):
		return "iap", bin
	case strings.Contains(lower, "aws-startsshsession") || (strings.Contains(lower, "aws") && strings.Contains(lower, "ssm")):
		return "ssm", bin
	case strings.Contains(lower, "cloudflared"):
		return "cloudflared", bin
	case strings.Contains(lower, "tailscale"):
		return "tailscale", bin
	default:
		return "", bin
	}
}

func proxyToolLabel(tool string) string {
	switch tool {
	case "iap":
		return "GCP IAP"
	case "ssm":
		return "AWS SSM"
	case "cloudflared":
		return "Cloudflare Access"
	case "tailscale":
		return "Tailscale"
	default:
		return tool
	}
}

func formatLinkPathSummary(lp LinkPath) string {
	switch lp.Kind {
	case RouteJump:
		if len(lp.ProxyJump) > 0 {
			return "jump via " + strings.Join(lp.ProxyJump, " -> ")
		}
		return RouteJump
	case RouteProxyCommand:
		if lp.ProxyTool != "" {
			label := proxyToolLabel(lp.ProxyTool)
			if lp.ProxyTool == "tailscale" && lp.Tailscale != nil {
				return "proxy command (" + formatTailscaleLabel(label, lp.Tailscale) + ")"
			}
			return "proxy command (" + label + ")"
		}
		return RouteProxyCommand
	case RouteTailnet:
		if lp.Tailscale != nil {
			return formatTailscaleLabel(RouteTailnet, lp.Tailscale)
		}
		return RouteTailnet
	default:
		return lp.Kind
	}
}

func formatTailscaleLabel(prefix string, ts *TailscalePath) string {
	switch ts.Mode {
	case "direct":
		return prefix + " (direct)"
	case "relayed":
		if ts.Relay != "" {
			return prefix + " (relayed via " + ts.Relay + ")"
		}
		return prefix + " (relayed)"
	default:
		return prefix
	}
}

func lookupTailscalePeer(ctx context.Context, targetHost string) *TailscalePath {
	if strings.TrimSpace(targetHost) == "" {
		return nil
	}
	out, err := tailscaleStatusFunc(ctx)
	if err != nil || len(out) == 0 {
		return nil
	}
	return ParseTailscaleStatus(out, targetHost)
}

func runTailscaleStatus(ctx context.Context) ([]byte, error) {
	if _, err := exec.LookPath("tailscale"); err != nil {
		return nil, nil
	}
	tctx, cancel := context.WithTimeout(ctx, tailscaleStatusTimeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, "tailscale", "status", "--json")
	cmd.WaitDelay = 2 * time.Second
	var buf bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &buf, max: tailscaleStatusMaxBytes}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("run tailscale status: %w", err)
	}
	return buf.Bytes(), nil
}

const maxLocalCmdOutputBytes = 64 << 10

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
	cut bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if len(p) > rem {
		l.cut = true
	}
	if rem > 0 {
		if len(p) > rem {
			l.buf.Write(p[:rem])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) StringEllipsis() string {
	s := l.buf.String()
	if l.cut {
		return s + "…"
	}
	return s
}

//nolint:unparam // explicit byte cap mirrors runBoundedOutput and keeps callers self-documenting
func runBoundedCombinedOutput(cmd *exec.Cmd, maxBytes int) ([]byte, error) {
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = 2 * time.Second
	}
	var buf bytes.Buffer
	w := &limitedBuffer{buf: &buf, max: maxBytes}
	cmd.Stdout = w
	cmd.Stderr = w
	err := cmd.Run()
	return buf.Bytes(), err
}

func runBoundedOutput(cmd *exec.Cmd, maxBytes int) ([]byte, error) {
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = 2 * time.Second
	}
	var out bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &out, max: maxBytes}
	cmd.Stderr = nil
	err := cmd.Run()
	return out.Bytes(), err
}

type tailscalePeerJSON struct {
	HostName     string   `json:"HostName"`
	DNSName      string   `json:"DNSName"`
	TailscaleIPs []string `json:"TailscaleIPs"`
	CurAddr      string   `json:"CurAddr"`
	Relay        string   `json:"Relay"`
}

// ParseTailscaleStatus inspects `tailscale status --json` output for a peer
// matching targetHost and reports whether the path is direct or relayed.
func ParseTailscaleStatus(raw []byte, targetHost string) *TailscalePath {
	var st struct {
		Peer map[string]tailscalePeerJSON `json:"Peer"`
	}
	if err := json.Unmarshal(raw, &st); err != nil || len(st.Peer) == 0 {
		return nil
	}
	target := normalizeHostToken(targetHost)
	if target == "" {
		return nil
	}
	targetAddr, isIP := parseCleanAddr(target)
	for _, peer := range st.Peer {
		if !tailscalePeerMatches(peer, target, targetAddr, isIP) {
			continue
		}
		return peerToTailscalePath(peer)
	}
	return nil
}

func normalizeHostToken(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

func parseCleanAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func tailscalePeerMatches(peer tailscalePeerJSON, target string, targetAddr netip.Addr, isIP bool) bool {
	if isIP {
		for _, ipStr := range peer.TailscaleIPs {
			if a, ok := parseCleanAddr(ipStr); ok && a == targetAddr {
				return true
			}
		}
		return false
	}
	dns := normalizeHostToken(peer.DNSName)
	if dns != "" && dns == target {
		return true
	}
	host := normalizeHostToken(peer.HostName)
	if host != "" && !strings.Contains(target, ".") && host == target {
		return true
	}
	return false
}

func peerToTailscalePath(peer tailscalePeerJSON) *TailscalePath {
	name := strings.TrimSuffix(CleanLine(strings.TrimSpace(peer.DNSName)), ".")
	if name == "" {
		name = CleanLine(strings.TrimSpace(peer.HostName))
	}
	if strings.TrimSpace(peer.CurAddr) != "" {
		return &TailscalePath{Mode: "direct", Peer: name}
	}
	if relay := CleanLine(strings.TrimSpace(peer.Relay)); relay != "" {
		return &TailscalePath{Mode: "relayed", Relay: relay, Peer: name}
	}
	return &TailscalePath{Mode: "unknown", Peer: name}
}
