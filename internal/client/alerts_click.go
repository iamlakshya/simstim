package client

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// SSHClickURL resolves h through local `ssh -G` and returns an ssh:// link
// suitable for an ntfy Click header on a phone (such as "ssh://me@my-vps" or
// "ssh://me@my-vps:2222"). It returns "" for non-SSH hosts, loopback addresses
// that a phone cannot dial, or when `ssh -G` is unavailable.
func SSHClickURL(ctx context.Context, h Host) string {
	if h.SSH == "" || (h.Machine != nil && h.Machine.Provider != "lima") {
		return ""
	}
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	vals, err := NewSSH(sctx, h, false).ConfigValues(sctx)
	cancel()
	if err != nil {
		return ""
	}
	return SSHClickURLFromConfig(vals)
}

// SSHClickURLFromConfig builds an ssh:// click URI from parsed `ssh -G` output.
// Loopback hosts return "" because a phone cannot connect to the laptop's loopback.
func SSHClickURLFromConfig(vals map[string][]string) string {
	host := CleanLine(strings.TrimSpace(firstSSHValue(vals["hostname"])))
	if host == "" || isLoopbackClickHost(host) {
		return ""
	}
	user := CleanLine(strings.TrimSpace(firstSSHValue(vals["user"])))
	port := CleanLine(strings.TrimSpace(firstSSHValue(vals["port"])))
	if port == "22" {
		port = ""
	}
	hostPort := host
	if port != "" {
		hostPort = net.JoinHostPort(strings.Trim(host, "[]"), port)
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		hostPort = "[" + host + "]"
	}
	u := &url.URL{Scheme: "ssh", Host: hostPort}
	if user != "" {
		u.User = url.User(user)
	}
	return u.String()
}

func isLoopbackClickHost(raw string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(raw), "[]")), ".")
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i]
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().IsLoopback() || addr.Unmap().IsUnspecified()
	}
	return false
}
