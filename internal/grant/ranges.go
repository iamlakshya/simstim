package grant

import (
	"bytes"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/egress/rules"
)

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
	loadRangesOnce   sync.Once
	defaultRanges    []refusedRange
	builtinAddrs     *AddressPolicy
	errLoadRanges    error
	loadBuiltinAddrs = BuiltinAddressPolicy

	// Special IPv6 prefixes that embed an IPv4 address (RFC 4291, RFC 6052,
	// RFC 3056, RFC 4380, RFC 2765).
	prefixIPv4Mapped = netip.MustParsePrefix("::ffff:0:0/96")
	prefixNAT64      = netip.MustParsePrefix("64:ff9b::/96")
	prefix6to4       = netip.MustParsePrefix("2002::/16")
	prefixTeredo     = netip.MustParsePrefix("2001::/32")
	prefixIPv4Trans  = netip.MustParsePrefix("::ffff:0:0:0/96")
)

func loadBuiltinRanges() ([]refusedRange, error) {
	loadRangesOnce.Do(func() {
		var rf rangesFile
		dec := toml.NewDecoder(bytes.NewReader(rules.RangesTOML()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rf); err != nil {
			errLoadRanges = fmt.Errorf("grant: decode embedded ranges: %w", err)
			return
		}
		out := make([]refusedRange, 0, len(rf.Ranges))
		for _, r := range rf.Ranges {
			pfx, err := ParseCIDR(r.CIDR)
			if err != nil {
				errLoadRanges = fmt.Errorf("grant: embedded range %q: %w", r.CIDR, err)
				return
			}
			out = append(out, refusedRange{prefix: pfx, reason: r.Reason, lan: r.LAN})
		}
		defaultRanges = out
		builtinAddrs = &AddressPolicy{ranges: out, hostAddrs: map[netip.Addr]struct{}{}}
	})
	return defaultRanges, errLoadRanges
}

// ParseCIDR parses standard CIDRs as well as short IPv4 CIDRs such as "10/8",
// "172.16/12", "192.168/16" and "100.64/10".
func ParseCIDR(raw string) (netip.Prefix, error) {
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

// AddressPolicy decides whether an IP address or CIDR is safe to dial.
// It always refuses loopback, link-local, metadata (including fd00:ec2::254),
// unspecified, multicast, broadcast, synthetic DNS (198.18/15), transition
// prefixes and every address of the host's own network interfaces. Private LAN
// ranges (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7) are permitted only
// when allowLAN is true (preset=open with network.lan=true) or explicitly
// granted by IP or CIDR.
type AddressPolicy struct {
	ranges          []refusedRange
	knowsHostAddrs  bool
	mu              sync.RWMutex
	hostAddrs       map[netip.Addr]struct{}
	extraHosts      []netip.Addr
	readHostAddrs   func() (map[netip.Addr]struct{}, error)
	refreshInterval time.Duration
	startedAt       time.Time
	lastRefresh     atomic.Int64 // monotonic elapsed nanoseconds since startedAt
	refreshMu       sync.Mutex
}

// BuiltinAddressPolicy returns a shared read-only AddressPolicy containing the
// built-in refused ranges without any host interface addresses (for offline
// policy checks).
func BuiltinAddressPolicy() (*AddressPolicy, error) {
	if _, err := loadBuiltinRanges(); err != nil {
		return nil, err
	}
	return builtinAddrs, nil
}

func (p *AddressPolicy) loopbackReason(clean netip.Addr) (string, bool) {
	if !clean.IsLoopback() {
		return "", false
	}
	for _, r := range p.ranges {
		if !r.lan && r.prefix.Contains(clean) {
			return r.reason, true
		}
	}
	return "", false
}

// RefusedAddrError indicates an address fell into a refused range or belonged
// to the host itself.
type RefusedAddrError struct {
	Addr   netip.Addr
	Reason string
	LAN    bool
}

func (e *RefusedAddrError) Error() string {
	switch {
	case e.Reason == "host's own address":
		return fmt.Sprintf("grant: address %s refused (%s). Try: connect to another host; the host's own interfaces are always refused.", e.Addr, e.Reason)
	case e.LAN:
		return fmt.Sprintf("grant: address %s refused (%s). Try: allow the address explicitly if it is intended.", e.Addr, e.Reason)
	default:
		return fmt.Sprintf("grant: address %s refused (%s). Try: use a public destination; this address range is always refused.", e.Addr, e.Reason)
	}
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

// CheckPrefixPolicy checks whether a single IP or CIDR prefix is refused.
// Single-IP prefixes delegate directly to CheckAddrPolicy; wider CIDRs also
// refuse prefixes overlapping any active refused range, embedded IPv4 refused
// range or host interface.
func (p *AddressPolicy) CheckPrefixPolicy(pfx netip.Prefix, allowLAN bool, allowExplicit func(netip.Addr) bool) error {
	if !pfx.IsValid() {
		return &RefusedAddrError{Reason: "invalid address"}
	}
	p.maybeRefreshHostAddrs()
	return p.checkPrefix(pfx, allowLAN, allowExplicit)
}

func (p *AddressPolicy) checkPrefix(pfx netip.Prefix, allowLAN bool, allowExplicit func(netip.Addr) bool) error {
	pfx = normalizePrefix(pfx)
	if pfx.IsSingleIP() {
		return p.checkAddr(pfx.Addr(), allowLAN, allowExplicit)
	}
	if err := p.checkPrefixHostAddrs(pfx); err != nil {
		return err
	}
	if err := p.checkAddr(pfx.Addr(), allowLAN, allowExplicit); err != nil {
		return err
	}
	if pfx.Addr().Is6() {
		if err := p.checkEmbeddedIPv4Prefix(pfx, allowLAN, allowExplicit); err != nil {
			return err
		}
	}
	explicit := allowExplicit != nil && allowExplicit(pfx.Addr())
	for _, r := range p.ranges {
		if r.lan && (allowLAN || explicit) {
			continue
		}
		if r.prefix.Overlaps(pfx) {
			return &RefusedAddrError{Addr: pfx.Addr(), Reason: r.reason, LAN: r.lan}
		}
	}
	return nil
}

func (p *AddressPolicy) checkEmbeddedIPv4Prefix(pfx netip.Prefix, allowLAN bool, allowExplicit func(netip.Addr) bool) error {
	// normalizePrefix already unmapped ::ffff:0:0/96 prefixes with Bits() >= 96
	// to IPv4, so any remaining overlap with prefixIPv4Mapped covers all of
	// ::ffff:0:0/96 (including loopback and cloud metadata).
	if pfx.Overlaps(prefixIPv4Mapped) {
		return &RefusedAddrError{Addr: pfx.Addr(), Reason: "IPv4-mapped IPv6 prefix overlaps refused IPv4 ranges"}
	}
	if pfx.Overlaps(prefixIPv4Trans) {
		return &RefusedAddrError{Addr: pfx.Addr(), Reason: "IPv4-translated prefix (RFC 2765)"}
	}
	if pfx.Overlaps(prefixNAT64) {
		if pfx.Bits() < 96 {
			return &RefusedAddrError{Addr: pfx.Addr(), Reason: "NAT64 prefix overlaps refused IPv4 ranges"}
		}
		b := pfx.Addr().As16()
		inner := netip.PrefixFrom(netip.AddrFrom4([4]byte(b[12:16])), pfx.Bits()-96).Masked()
		if err := p.checkPrefix(inner, allowLAN, allowExplicit); err != nil {
			return &RefusedAddrError{Addr: pfx.Addr(), Reason: "NAT64 prefix embeds refused range " + inner.String()}
		}
	}
	return nil
}

func normalizePrefix(pfx netip.Prefix) netip.Prefix {
	pfx = pfx.Masked()
	if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
		return netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Masked()
	}
	return pfx
}

func (p *AddressPolicy) checkAddr(addr netip.Addr, allowLAN bool, allowExplicit func(netip.Addr) bool) error {
	if !addr.IsValid() {
		return &RefusedAddrError{Addr: addr, Reason: "invalid address"}
	}
	clean := addr.WithZone("").Unmap()
	if p.isHostAddr(clean) {
		if reason, ok := p.loopbackReason(clean); ok {
			return &RefusedAddrError{Addr: clean, Reason: reason}
		}
		return &RefusedAddrError{Addr: clean, Reason: "host's own address"}
	}
	explicit := allowExplicit != nil && allowExplicit(clean)
	if clean.Is6() {
		if err := p.checkEmbeddedIPv4(clean, allowLAN, allowExplicit); err != nil {
			return err
		}
	}
	for _, r := range p.ranges {
		if r.lan && (allowLAN || explicit) {
			continue
		}
		if r.prefix.Contains(clean) {
			return &RefusedAddrError{Addr: clean, Reason: r.reason, LAN: r.lan}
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
