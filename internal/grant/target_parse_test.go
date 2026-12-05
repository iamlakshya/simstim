package grant

import (
	"net/netip"
	"testing"
)

func TestNetworkTargetParsersParity(t *testing.T) {
	t.Run("underscore DNS label passes CheckTarget, CheckHost and ParseNetRule", func(t *testing.T) {
		const raw = "service_name.example"
		if got, ce := CheckTarget(raw, CheckOptions{}); ce != nil || got != raw {
			t.Errorf("CheckTarget(%q) = (%q, %v), want (%q, nil)", raw, got, ce, raw)
		}
		if res, err := CheckHost(raw, false, false); err != nil || res.Host != raw || res.Canonical != raw {
			t.Errorf("CheckHost(%q) = (%+v, %v), want host %q", raw, res, err, raw)
		}
		if nr, err := ParseNetRule(raw, false); err != nil || nr.Host != raw {
			t.Errorf("ParseNetRule(%q) = (%+v, %v), want host %q", raw, nr, err, raw)
		}
	})

	t.Run("ASCII control bytes in path fail CheckTarget, CheckHost and ParseNetRule", func(t *testing.T) {
		for _, raw := range []string{
			"api.example.com/v1/\x01bad",
			"GET api.example.com/v1/\x1fbad",
			"api.example.com/v1/\x7fbad",
		} {
			if _, ce := CheckTarget(raw, CheckOptions{}); ce == nil {
				t.Errorf("CheckTarget(%q) = nil, want error", raw)
			}
			if _, err := CheckHost(raw, false, false); err == nil {
				t.Errorf("CheckHost(%q) = nil, want error", raw)
			}
			if _, err := ParseNetRule(raw, false); err == nil {
				t.Errorf("ParseNetRule(%q) = nil, want error", raw)
			}
		}
	})

	t.Run("non-ASCII deny rule without --idn passes CheckTarget, CheckHost and ParseNetRule", func(t *testing.T) {
		const raw = "münchen.example"
		const wantASCII = "xn--mnchen-3ya.example"
		if got, ce := CheckTarget(raw, CheckOptions{IsDeny: true}); ce != nil || got != wantASCII {
			t.Errorf("CheckTarget(deny %q) = (%q, %v), want (%q, nil)", raw, got, ce, wantASCII)
		}
		if res, err := CheckHost(raw, true, false); err != nil || res.Host != wantASCII || res.Canonical != wantASCII {
			t.Errorf("CheckHost(deny %q) = (%+v, %v), want %q", raw, res, err, wantASCII)
		}
		if nr, err := ParseNetRule(raw, true); err != nil || nr.Host != wantASCII {
			t.Errorf("ParseNetRule(deny %q) = (%+v, %v), want %q", raw, nr, err, wantASCII)
		}
	})

	t.Run("IP and CIDR canonicalisation matches across CheckTarget and CheckHost", func(t *testing.T) {
		cidr10 := netip.AddrFrom4([4]byte{10, 0, 0, 0}).String() + "/8"
		cidr192 := netip.AddrFrom4([4]byte{192, 168, 0, 0}).String() + "/16"
		cases := []struct {
			raw       string
			wantCanon string
			wantHost  string
		}{
			{"10/8", cidr10, cidr10},
			{"192.168/16:5432", cidr192 + ":5432", cidr192},
			{"[::ffff:203.0.113.7]:443", "203.0.113.7:443", "203.0.113.7"},
			{"[2001:db8::1]:8443", "[2001:db8::1]:8443", "2001:db8::1"},
		}
		for _, tc := range cases {
			gotTarget, ce := CheckTarget(tc.raw, CheckOptions{})
			if ce != nil || gotTarget != tc.wantCanon {
				t.Errorf("CheckTarget(%q) = (%q, %v), want (%q, nil)", tc.raw, gotTarget, ce, tc.wantCanon)
			}
			res, err := CheckHost(tc.raw, false, false)
			if err != nil || res.Canonical != tc.wantCanon || res.Host != tc.wantHost {
				t.Errorf("CheckHost(%q) = (Canonical=%q Host=%q, %v), want (%q, %q, nil)", tc.raw, res.Canonical, res.Host, err, tc.wantCanon, tc.wantHost)
			}
		}
	})

	t.Run("URL scheme rejected across CheckTarget, CheckHost and ParseNetRule", func(t *testing.T) {
		const raw = "https://bad-host.example"
		if _, ce := CheckTarget(raw, CheckOptions{AllowIDN: true}); ce == nil {
			t.Errorf("CheckTarget(%q) = nil, want error", raw)
		}
		if _, err := CheckHost(raw, false, true); err == nil {
			t.Errorf("CheckHost(%q) = nil, want error", raw)
		}
		if _, err := ParseNetRule(raw, false); err == nil {
			t.Errorf("ParseNetRule(%q) = nil, want error", raw)
		}
	})
}
