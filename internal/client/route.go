package client

import (
	"context"
	"net/netip"
	"strings"
)

// Route kinds reported by `host doctor` and the launcher's host details line
// from `ssh -G` (isolation spec 14.13).
const (
	RouteDirect       = "direct"
	RouteJump         = "jump"
	RouteProxyCommand = "proxy command"
	RouteTailnet      = "tailnet"
)

var (
	// Tailscale and Headscale IPv4 CGNAT range (100.64/10, RFC 6598, spec 14.13).
	tailnetV4Prefix = netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10)
	// Tailscale IPv6 ULA range.
	tailnetV6Prefix = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// SSHRoute describes how OpenSSH reaches a host, parsed from `ssh -G`
// (isolation spec 14.13).
type SSHRoute struct {
	Kind string `json:"kind"`
	Via  string `json:"via,omitempty"`
}

// String formats r as printed after "route: " by `host doctor` and shown on
// the launcher's details line: "direct", "jump via <alias>", "proxy command"
// or "tailnet".
func (r SSHRoute) String() string {
	switch r.Kind {
	case RouteJump:
		if r.Via != "" {
			return "jump via " + r.Via
		}
		return RouteJump
	case RouteProxyCommand, RouteTailnet, RouteDirect:
		return r.Kind
	default:
		return ""
	}
}

// RouteFromConfig classifies a host's SSH route from parsed `ssh -G` output
// (isolation spec 14.13):
//   - "jump via <alias>" when ProxyJump is set (and not "none")
//   - "proxy command" when ProxyCommand is set (and not "none")
//   - "tailnet" when HostName is in 100.64/10, fd7a:115c:a1e0::/48 or under ts.net
//   - "direct" otherwise
func RouteFromConfig(vals map[string][]string) SSHRoute {
	if len(vals) == 0 {
		return SSHRoute{}
	}
	if via := firstActiveSSHValue(vals["proxyjump"]); via != "" {
		return SSHRoute{Kind: RouteJump, Via: CleanLine(via)}
	}
	if firstActiveSSHValue(vals["proxycommand"]) != "" {
		return SSHRoute{Kind: RouteProxyCommand}
	}
	if isTailnetHost(firstSSHValue(vals["hostname"])) {
		return SSHRoute{Kind: RouteTailnet}
	}
	return SSHRoute{Kind: RouteDirect}
}

// ParseRouteOutput parses raw `ssh -G` stdout into an SSHRoute.
func ParseRouteOutput(out []byte) (SSHRoute, error) {
	vals, err := parseConfigValues(out)
	if err != nil {
		return SSHRoute{}, err
	}
	return RouteFromConfig(vals), nil
}

// ResolveHostRoute runs `ssh -G` locally for an SSH host (without making a
// network connection) and returns its route. Non-SSH provider hosts return an
// empty route and nil error.
func ResolveHostRoute(ctx context.Context, h Host) (SSHRoute, error) {
	if h.SSH == "" || (h.Machine != nil && h.Machine.Provider != "lima") {
		return SSHRoute{}, nil
	}
	vals, err := (&SSH{Host: h, Store: storeFromContext(ctx)}).ConfigValues(ctx)
	if err != nil {
		return SSHRoute{}, err
	}
	return RouteFromConfig(vals), nil
}

// HostRoute returns the formatted SSH route for h ("direct", "jump via <alias>",
// "proxy command" or "tailnet"), or "" for non-SSH hosts or when `ssh -G` fails.
func HostRoute(ctx context.Context, h Host) string {
	r, err := ResolveHostRoute(ctx, h)
	if err != nil {
		return ""
	}
	return r.String()
}

func firstSSHValue(list []string) string {
	for _, v := range list {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func firstActiveSSHValue(list []string) string {
	v := firstSSHValue(list)
	if v == "" || strings.EqualFold(v, "none") {
		return ""
	}
	return v
}

func isTailnetHost(raw string) bool {
	host := strings.TrimSpace(raw)
	if host == "" {
		return false
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return tailnetV4Prefix.Contains(addr) || tailnetV6Prefix.Contains(addr)
	}
	lower := strings.TrimSuffix(strings.ToLower(host), ".")
	return lower == "ts.net" || strings.HasSuffix(lower, ".ts.net")
}
