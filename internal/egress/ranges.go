package egress

import (
	"net/netip"
	"time"

	"github.com/iamlakshya/simstim/internal/grant"
)

// AddressPolicy decides whether an IP address or CIDR is safe to dial.
// Shared with internal/grant so the egress process and policy check apply the
// exact same refused-range and host-interface rules (decision 0064).
type AddressPolicy = grant.AddressPolicy

// RefusedAddrError indicates an address fell into a refused range or belonged
// to the host itself.
type RefusedAddrError = grant.RefusedAddrError

// NewAddressPolicy builds an AddressPolicy containing the refused ranges plus
// the host's own network interface addresses.
func NewAddressPolicy(extraHostAddrs ...netip.Addr) (*AddressPolicy, error) {
	return grant.NewAddressPolicy(extraHostAddrs...)
}

// NewAddressPolicyWithHosts builds an AddressPolicy with explicit host
// interface addresses.
func NewAddressPolicyWithHosts(hostAddrs []netip.Addr) (*AddressPolicy, error) {
	return grant.NewAddressPolicyWithHosts(hostAddrs)
}

// NewAddressPolicyWithReader builds an AddressPolicy reading host interface
// addresses from reader with the given refresh interval.
func NewAddressPolicyWithReader(reader func() ([]netip.Addr, error), refreshInterval time.Duration) (*AddressPolicy, error) {
	return grant.NewAddressPolicyWithReader(reader, refreshInterval)
}
