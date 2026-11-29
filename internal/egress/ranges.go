package egress

import "github.com/iamlakshya/simstim/internal/grant"

// AddressPolicy decides whether an IP address or CIDR is safe to dial.
// Shared with internal/grant so the egress process and policy check apply the
// exact same refused-range and host-interface rules (decision 0064).
type AddressPolicy = grant.AddressPolicy

// RefusedAddrError indicates an address fell into a refused range or belonged
// to the host itself.
type RefusedAddrError = grant.RefusedAddrError

// Constructors shared with internal/grant.
var (
	NewAddressPolicy           = grant.NewAddressPolicy
	NewAddressPolicyWithHosts  = grant.NewAddressPolicyWithHosts
	NewAddressPolicyWithReader = grant.NewAddressPolicyWithReader
)
