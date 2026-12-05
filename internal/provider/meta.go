package provider

// Capabilities describes optional provider traits used by onboarding and host
// creation without importing concrete provider packages.
type Capabilities struct {
	// NamedCleanup is true when the provider names machines with
	// MachineName(host), so a cancelled create can probe and delete a
	// half-made machine by name.
	NamedCleanup bool
	// DefaultTrusted is true when hosts from this provider start trusted by
	// default (decision 0062).
	DefaultTrusted bool
	// DefaultIdleStop is non-empty when machines power themselves off via
	// the helper's idle timer (for example "30m" for local VMs).
	DefaultIdleStop string
}

// CapabilityProvider is optionally implemented by providers to declare their
// lifecycle and onboarding traits.
type CapabilityProvider interface {
	Capabilities() Capabilities
}

// PlaceStep is one guided-setup instruction for a provider.
type PlaceStep struct {
	Say string
	Run string
}

// PlaceProbe supplies host facts to a provider's onboarding readiness check.
type PlaceProbe struct {
	GOOS string
	Has  func(name string) bool
	// CredentialSource overrides a provider's live credential check when
	// non-nil (used by tests and demos).
	CredentialSource func(provider string) string
}

// PlaceInfo describes how a provider appears in the guided setup.
type PlaceInfo struct {
	Title string
	Ready bool
	Note  string
	Steps []PlaceStep
}

// PlaceProvider is optionally implemented by providers that appear in the
// guided setup's "where will agents run?" picker.
type PlaceProvider interface {
	DescribePlace(probe PlaceProbe) PlaceInfo
}

// CapabilitiesOf returns p's declared capabilities and true when p implements
// CapabilityProvider.
func CapabilitiesOf(p Provider) (Capabilities, bool) {
	if cp, ok := p.(CapabilityProvider); ok {
		return cp.Capabilities(), true
	}
	return Capabilities{}, false
}
