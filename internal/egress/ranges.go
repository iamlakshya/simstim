package egress

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pelletier/go-toml/v2"
)

const defaultHostRefreshInterval = 60 * time.Second

type refusedRange struct {
	prefix netip.Prefix
	reason string
	lan    bool
}

type rangesFile struct {
	Ranges []rangeEntry `toml:"ranges"`
}

type rangeEntry struct {
	CIDR   string `toml:"cidr"`
	Reason string `toml:"reason"`
	Source string `toml:"source"`
	LAN    bool   `toml:"lan"`
}

var (
	loadRangesOnce sync.Once
	defaultRanges  []refusedRange
	errLoadRanges  error

	// Special IPv6 prefixes that embed an IPv4 address (RFC 6052, RFC 3056,
	// RFC 4380, RFC 2765).
	prefixNAT64     = netip.MustParsePrefix("64:ff9b::/96")
	prefix6to4      = netip.MustParsePrefix("2002::/16")
	prefixTeredo    = netip.MustParsePrefix("2001::/32")
	prefixIPv4Trans = netip.MustParsePrefix("::ffff:0:0:0/96")
)

func builtinRanges() ([]refusedRange, error) {
	loadRangesOnce.Do(func() {
		raw, err := rulesFS.ReadFile("rules/ranges.toml")
		if err != nil {
			errLoadRanges = fmt.Errorf("egress: read embedded ranges: %w", err)
			return
		}
		var rf rangesFile
		dec := toml.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rf); err != nil {
			errLoadRanges = fmt.Errorf("egress: decode embedded ranges: %w", err)
			return
		}
		out := make([]refusedRange, 0, len(rf.Ranges))
		for _, r := range rf.Ranges {
			pfx, err := parseCIDR(r.CIDR)
			if err != nil {
				errLoadRanges = fmt.Errorf("egress: embedded range %q: %w", r.CIDR, err)
				return
			}
			out = append(out, refusedRange{prefix: pfx, reason: r.Reason, lan: r.LAN})
		}
		defaultRanges = out
	})
	return defaultRanges, errLoadRanges
}

// parseCIDR parses standard CIDRs as well as short IPv4 CIDRs such as "10/8",
// "172.16/12", "192.168/16" and "100.64/10".
func parseCIDR(raw string) (netip.Prefix, error) {
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		return pfx.Masked(), nil
	}
	parts := strings.SplitN(raw, "/", 2)
	if len(parts) != 2 || strings.ContainsRune(parts[0], ':') {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q. Try: use address/prefix syntax", raw)
	}
	octets := strings.Split(parts[0], ".")
	if len(octets) == 0 || len(octets) > 4 {
		return netip.Prefix{}, fmt.Errorf("invalid IPv4 CIDR %q. Try: use address/prefix syntax", raw)
	}
	var b [4]byte
	for i, o := range octets {
		v, err := strconv.Atoi(o)
		if err != nil || v < 0 || v > 255 {
			return netip.Prefix{}, fmt.Errorf("invalid IPv4 CIDR %q. Try: use valid octets", raw)
		}
		b[i] = byte(v)
	}
	bits, err := strconv.Atoi(parts[1])
	if err != nil || bits < 0 || bits > 32 {
		return netip.Prefix{}, fmt.Errorf("invalid IPv4 prefix length in %q. Try: use 0 to 32", raw)
	}
	return netip.PrefixFrom(netip.AddrFrom4(b), bits).Masked(), nil
}

// AddressPolicy decides whether a resolved IP address may be dialled.
// It always refuses loopback, link-local, metadata (including fd00:ec2::254),
// unspecified, multicast, broadcast, synthetic DNS (198.18/15), transition
// prefixes and every address of the host's own network interfaces. Private LAN
// ranges (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7) are permitted only
// when allowLAN is true (preset=open with network.lan=true) or explicitly
// granted by IP or CIDR.
type AddressPolicy struct {
	ranges          []refusedRange
	mu              sync.RWMutex
	hostAddrs       map[netip.Addr]struct{}
	extraHosts      []netip.Addr
	readHostAddrs   func() (map[netip.Addr]struct{}, error)
	refreshInterval time.Duration
	lastRefresh     atomic.Int64
	refreshMu       sync.Mutex
}

// NewAddressPolicy loads the built-in refused ranges and captures the host's
// own interface addresses at start via net.Interfaces, refreshing them
// periodically (every 60s) and on RefreshHostAddrs.
func NewAddressPolicy(extraHostAddrs ...netip.Addr) (*AddressPolicy, error) {
	ranges, err := builtinRanges()
	if err != nil {
		return nil, err
	}
	extra := make([]netip.Addr, 0, len(extraHostAddrs))
	initial := make(map[netip.Addr]struct{}, len(extraHostAddrs))
	for _, a := range extraHostAddrs {
		if a.IsValid() {
			clean := a.WithZone("").Unmap()
			extra = append(extra, clean)
			initial[clean] = struct{}{}
		}
	}
	p := &AddressPolicy{
		ranges:          ranges,
		hostAddrs:       initial,
		extraHosts:      extra,
		readHostAddrs:   collectHostAddrs,
		refreshInterval: defaultHostRefreshInterval,
	}
	p.RefreshHostAddrs()
	return p, nil
}

// NewAddressPolicyWithHosts builds an AddressPolicy with an explicit fixed
// host address set, for deterministic tests.
func NewAddressPolicyWithHosts(hostAddrs []netip.Addr) (*AddressPolicy, error) {
	ranges, err := builtinRanges()
	if err != nil {
		return nil, err
	}
	m := make(map[netip.Addr]struct{}, len(hostAddrs))
	for _, a := range hostAddrs {
		if a.IsValid() {
			m[a.WithZone("").Unmap()] = struct{}{}
		}
	}
	return &AddressPolicy{ranges: ranges, hostAddrs: m}, nil
}

// NewAddressPolicyWithReader builds an AddressPolicy whose host interface
// addresses are read via reader at start, on RefreshHostAddrs, and every
// refreshInterval (defaulting to 60s when <= 0). Intended for deterministic
// interface-change tests.
func NewAddressPolicyWithReader(reader func() ([]netip.Addr, error), refreshInterval time.Duration) (*AddressPolicy, error) {
	ranges, err := builtinRanges()
	if err != nil {
		return nil, err
	}
	if refreshInterval <= 0 {
		refreshInterval = defaultHostRefreshInterval
	}
	p := &AddressPolicy{
		ranges:          ranges,
		hostAddrs:       map[netip.Addr]struct{}{},
		refreshInterval: refreshInterval,
		readHostAddrs: func() (map[netip.Addr]struct{}, error) {
			addrs, err := reader()
			if err != nil {
				return nil, err
			}
			out := make(map[netip.Addr]struct{}, len(addrs))
			for _, a := range addrs {
				if a.IsValid() {
					out[a.WithZone("").Unmap()] = struct{}{}
				}
			}
			return out, nil
		},
	}
	p.RefreshHostAddrs()
	return p, nil
}

// RefreshHostAddrs re-reads the host's network interface addresses and updates
// the refused host-address set atomically. If reading fails transiently, the
// previously captured host addresses are kept.
func (p *AddressPolicy) RefreshHostAddrs() bool {
	if p == nil || p.readHostAddrs == nil {
		return false
	}
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
	fresh, err := p.readHostAddrs()
	if err != nil {
		return false
	}
	for _, a := range p.extraHosts {
		fresh[a] = struct{}{}
	}
	p.mu.Lock()
	p.hostAddrs = fresh
	p.mu.Unlock()
	p.lastRefresh.Store(time.Now().UnixNano())
	return true
}

func (p *AddressPolicy) canRefresh() bool {
	return p != nil && p.readHostAddrs != nil
}

func (p *AddressPolicy) refreshPeriod() time.Duration {
	if p == nil || p.refreshInterval <= 0 {
		return defaultHostRefreshInterval
	}
	return p.refreshInterval
}

func (p *AddressPolicy) maybeRefreshHostAddrs() {
	if p == nil || p.readHostAddrs == nil || p.refreshInterval <= 0 {
		return
	}
	now := time.Now().UnixNano()
	if now-p.lastRefresh.Load() < p.refreshInterval.Nanoseconds() {
		return
	}
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
	if time.Now().UnixNano()-p.lastRefresh.Load() < p.refreshInterval.Nanoseconds() {
		return
	}
	fresh, err := p.readHostAddrs()
	if err != nil {
		return
	}
	for _, a := range p.extraHosts {
		fresh[a] = struct{}{}
	}
	p.mu.Lock()
	p.hostAddrs = fresh
	p.mu.Unlock()
	p.lastRefresh.Store(time.Now().UnixNano())
}

func (p *AddressPolicy) isHostAddr(clean netip.Addr) bool {
	p.mu.RLock()
	_, own := p.hostAddrs[clean]
	p.mu.RUnlock()
	return own
}

func collectHostAddrs() (map[netip.Addr]struct{}, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("egress: list host interfaces: %w", err)
	}
	out := map[netip.Addr]struct{}{}
	for _, iface := range ifaces {
		ifAddrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range ifAddrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				out[addr.WithZone("").Unmap()] = struct{}{}
			}
		}
	}
	return out, nil
}

// RefusedAddrError indicates an address fell into a refused range or belonged
// to the host itself.
type RefusedAddrError struct {
	Addr   netip.Addr
	Reason string
}

func (e *RefusedAddrError) Error() string {
	if e.Reason == "host's own address" {
		return fmt.Sprintf("egress: address %s refused (%s). Try: connect to another host; the host's own interfaces are always refused", e.Addr, e.Reason)
	}
	return fmt.Sprintf("egress: address %s refused (%s). Try: allow the address explicitly if it is intended", e.Addr, e.Reason)
}

// CheckAddr checks whether addr is safe to dial with private LAN ranges
// refused unless allowExplicit returns true.
func (p *AddressPolicy) CheckAddr(addr netip.Addr, allowExplicit func(netip.Addr) bool) error {
	return p.CheckAddrPolicy(addr, false, allowExplicit)
}

// CheckAddrPolicy checks whether addr is safe to dial. When allowLAN is true,
// private LAN ranges (10/8, 172.16/12, 192.168/16, 100.64/10 and fc00::/7) are
// permitted while the host's own interface addresses and every non-LAN refused
// range (loopback, link-local, cloud metadata including fd00:ec2::254,
// unspecified, multicast, broadcast, synthetic DNS 198.18/15 and transition
// prefixes) stay refused.
func (p *AddressPolicy) CheckAddrPolicy(addr netip.Addr, allowLAN bool, allowExplicit func(netip.Addr) bool) error {
	p.maybeRefreshHostAddrs()
	return p.checkAddr(addr, allowLAN, allowExplicit)
}

func (p *AddressPolicy) checkAddr(addr netip.Addr, allowLAN bool, allowExplicit func(netip.Addr) bool) error {
	if !addr.IsValid() {
		return &RefusedAddrError{Addr: addr, Reason: "invalid address"}
	}
	clean := addr.WithZone("").Unmap()
	if p.isHostAddr(clean) {
		return &RefusedAddrError{Addr: clean, Reason: "host's own address"}
	}
	if allowExplicit != nil && allowExplicit(clean) {
		return nil
	}
	if clean.Is6() {
		if err := p.checkEmbeddedIPv4(clean, allowLAN, allowExplicit); err != nil {
			return err
		}
	}
	for _, r := range p.ranges {
		if r.lan && allowLAN {
			continue
		}
		if r.prefix.Contains(clean) {
			return &RefusedAddrError{Addr: clean, Reason: r.reason}
		}
	}
	return nil
}

// checkEmbeddedIPv4 unpacks IPv4 addresses carried inside IPv6 transition
// formats (NAT64, 6to4, Teredo and IPv4-translated) and checks each against
// the IPv4 refused ranges and host addresses.
func (p *AddressPolicy) checkEmbeddedIPv4(addr netip.Addr, allowLAN bool, allowExplicit func(netip.Addr) bool) error {
	b := addr.As16()
	switch {
	case prefixNAT64.Contains(addr):
		inner := netip.AddrFrom4([4]byte(b[12:16]))
		if err := p.checkAddr(inner, allowLAN, allowExplicit); err != nil {
			return &RefusedAddrError{Addr: addr, Reason: "NAT64 embeds refused address " + inner.String()}
		}
	case prefixIPv4Trans.Contains(addr):
		inner := netip.AddrFrom4([4]byte(b[12:16]))
		if err := p.checkAddr(inner, allowLAN, allowExplicit); err != nil {
			return &RefusedAddrError{Addr: addr, Reason: "IPv4-translated embeds refused address " + inner.String()}
		}
		return &RefusedAddrError{Addr: addr, Reason: "IPv4-translated prefix (RFC 2765)"}
	case prefix6to4.Contains(addr):
		inner := netip.AddrFrom4([4]byte(b[2:6]))
		if err := p.checkAddr(inner, allowLAN, allowExplicit); err != nil {
			return &RefusedAddrError{Addr: addr, Reason: "6to4 embeds refused address " + inner.String()}
		}
	case prefixTeredo.Contains(addr):
		server := netip.AddrFrom4([4]byte(b[4:8]))
		if err := p.checkAddr(server, allowLAN, allowExplicit); err != nil {
			return &RefusedAddrError{Addr: addr, Reason: "Teredo server embeds refused address " + server.String()}
		}
		client := netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
		if err := p.checkAddr(client, allowLAN, allowExplicit); err != nil {
			return &RefusedAddrError{Addr: addr, Reason: "Teredo client embeds refused address " + client.String()}
		}
	}
	return nil
}
