package grant

import (
	"fmt"
	"net"
	"net/netip"
	"time"
)

const defaultHostRefreshInterval = 60 * time.Second

// NewAddressPolicy loads the built-in refused ranges and captures the host's
// own interface addresses at start via net.Interfaces, refreshing them
// periodically (every 60s) and on RefreshHostAddrs.
func NewAddressPolicy(extraHostAddrs ...netip.Addr) (*AddressPolicy, error) {
	ranges, err := loadBuiltinRanges()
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
		knowsHostAddrs:  true,
		hostAddrs:       initial,
		extraHosts:      extra,
		readHostAddrs:   collectHostAddrs,
		refreshInterval: defaultHostRefreshInterval,
		startedAt:       time.Now(),
	}
	if err := p.refreshHostAddrs(); err != nil {
		return nil, fmt.Errorf("grant: load initial host interface addresses: %w. Try: check host network interface permissions", err)
	}
	return p, nil
}

// NewAddressPolicyWithHosts builds an AddressPolicy with an explicit fixed
// host address set, for deterministic tests.
func NewAddressPolicyWithHosts(hostAddrs []netip.Addr) (*AddressPolicy, error) {
	ranges, err := loadBuiltinRanges()
	if err != nil {
		return nil, err
	}
	m := make(map[netip.Addr]struct{}, len(hostAddrs))
	for _, a := range hostAddrs {
		if a.IsValid() {
			m[a.WithZone("").Unmap()] = struct{}{}
		}
	}
	return &AddressPolicy{ranges: ranges, knowsHostAddrs: true, hostAddrs: m}, nil
}

// NewAddressPolicyWithReader builds an AddressPolicy whose host interface
// addresses are read via reader at start, on RefreshHostAddrs, and every
// refreshInterval (defaulting to 60s when <= 0).
func NewAddressPolicyWithReader(reader func() ([]netip.Addr, error), refreshInterval time.Duration) (*AddressPolicy, error) {
	ranges, err := loadBuiltinRanges()
	if err != nil {
		return nil, err
	}
	if refreshInterval <= 0 {
		refreshInterval = defaultHostRefreshInterval
	}
	p := &AddressPolicy{
		ranges:          ranges,
		knowsHostAddrs:  true,
		hostAddrs:       map[netip.Addr]struct{}{},
		refreshInterval: refreshInterval,
		startedAt:       time.Now(),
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
	if err := p.refreshHostAddrs(); err != nil {
		return nil, fmt.Errorf("grant: load initial host interface addresses: %w. Try: check host network interface permissions", err)
	}
	return p, nil
}

// HasHostAddrs reports whether p tracks the host's own network interface
// addresses (true on the host, false in offline BuiltinAddressPolicy).
func (p *AddressPolicy) HasHostAddrs() bool {
	return p != nil && p.knowsHostAddrs
}

// CanRefresh reports whether p has a live interface reader.
func (p *AddressPolicy) CanRefresh() bool {
	return p != nil && p.readHostAddrs != nil
}

// RefreshPeriod returns the periodic interface refresh interval.
func (p *AddressPolicy) RefreshPeriod() time.Duration {
	if p == nil || p.refreshInterval <= 0 {
		return defaultHostRefreshInterval
	}
	return p.refreshInterval
}

// RefreshHostAddrs re-reads the host's network interface addresses and updates
// the refused host-address set atomically. If reading fails transiently, the
// previously captured host addresses are kept.
func (p *AddressPolicy) RefreshHostAddrs() bool {
	if p == nil || p.readHostAddrs == nil {
		return false
	}
	return p.refreshHostAddrs() == nil
}

func (p *AddressPolicy) elapsedNanos() int64 {
	return int64(time.Since(p.startedAt))
}

func (p *AddressPolicy) refreshDue() bool {
	return p.elapsedNanos()-p.lastRefresh.Load() >= p.refreshInterval.Nanoseconds()
}

func (p *AddressPolicy) refreshHostAddrs() error {
	if p == nil || p.readHostAddrs == nil {
		return nil
	}
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
	return p.refreshHostAddrsLocked(false)
}

func (p *AddressPolicy) maybeRefreshHostAddrs() {
	if p == nil || p.readHostAddrs == nil || p.refreshInterval <= 0 || !p.refreshDue() {
		return
	}
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
	if !p.refreshDue() {
		return
	}
	_ = p.refreshHostAddrsLocked(true)
}

func (p *AddressPolicy) refreshHostAddrsLocked(advanceOnErr bool) error {
	fresh, err := p.readHostAddrs()
	if err != nil {
		if advanceOnErr {
			// Back off periodic retries after a failure while keeping the last
			// known snapshot so every outbound dial check does not serialise on
			// net.Interfaces().
			p.lastRefresh.Store(p.elapsedNanos())
		}
		return err
	}
	for _, a := range p.extraHosts {
		fresh[a] = struct{}{}
	}
	p.mu.Lock()
	p.hostAddrs = fresh
	p.mu.Unlock()
	p.lastRefresh.Store(p.elapsedNanos())
	return nil
}

func (p *AddressPolicy) isHostAddr(clean netip.Addr) bool {
	p.mu.RLock()
	_, own := p.hostAddrs[clean]
	p.mu.RUnlock()
	return own
}

func (p *AddressPolicy) checkPrefixHostAddrs(pfx netip.Prefix) error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for a := range p.hostAddrs {
		if pfx.Contains(a) {
			if reason, ok := p.loopbackReason(a); ok {
				return &RefusedAddrError{Addr: a, Reason: reason}
			}
			return &RefusedAddrError{Addr: a, Reason: "host's own address"}
		}
	}
	return nil
}

func collectHostAddrs() (map[netip.Addr]struct{}, error) {
	return collectHostAddrsFrom(net.Interfaces, func(ifc net.Interface) ([]net.Addr, error) {
		return ifc.Addrs()
	})
}

func collectHostAddrsFrom(listIfaces func() ([]net.Interface, error), addrsOf func(net.Interface) ([]net.Addr, error)) (map[netip.Addr]struct{}, error) {
	ifaces, err := listIfaces()
	if err != nil {
		return nil, fmt.Errorf("grant: list host interfaces: %w", err)
	}
	out := map[netip.Addr]struct{}{}
	for _, iface := range ifaces {
		ifAddrs, err := addrsOf(iface)
		if err != nil {
			return nil, fmt.Errorf("grant: read addresses for interface %s: %w", iface.Name, err)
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
