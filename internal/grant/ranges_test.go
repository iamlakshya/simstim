package grant

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestNewAddressPolicyFailsWhenInitialInterfaceReadFails(t *testing.T) {
	_, err := NewAddressPolicyWithReader(func() ([]netip.Addr, error) {
		return nil, errors.New("simulated netlink failure")
	}, time.Minute)
	if err == nil {
		t.Fatal("NewAddressPolicyWithReader succeeded despite initial interface read failure")
	}
	if !strings.Contains(err.Error(), "Try:") {
		t.Errorf("error missing Try: hint: %v", err)
	}
}

func TestAddressPolicyRetainsPreviousSnapshotOnPartialOrFailedRefresh(t *testing.T) {
	hostIP := netip.MustParseAddr("198.51.100.42")
	failNext := false
	ap, err := NewAddressPolicyWithReader(func() ([]netip.Addr, error) {
		if failNext {
			return nil, errors.New("transient interface read error")
		}
		return []netip.Addr{hostIP}, nil
	}, time.Hour)
	if err != nil {
		t.Fatalf("NewAddressPolicyWithReader: %v", err)
	}
	if err := ap.CheckAddrPolicy(hostIP, true, nil); err == nil {
		t.Fatalf("initial host IP %s was not refused", hostIP)
	}

	failNext = true
	if ok := ap.RefreshHostAddrs(); ok {
		t.Fatal("RefreshHostAddrs returned true on failing reader")
	}
	if err := ap.CheckAddrPolicy(hostIP, true, nil); err == nil {
		t.Fatalf("host IP %s became allowed after failed refresh", hostIP)
	}

	// collectHostAddrsFrom must fail rather than publish a partial snapshot
	// when one interface's Addrs() call returns an error.
	ifaces := []net.Interface{{Name: "eth0"}, {Name: "eth1"}}
	_, cerr := collectHostAddrsFrom(
		func() ([]net.Interface, error) { return ifaces, nil },
		func(ifc net.Interface) ([]net.Addr, error) {
			if ifc.Name == "eth1" {
				return nil, errors.New("permission denied")
			}
			return []net.Addr{&net.IPNet{IP: net.IPv4(198, 51, 100, 42), Mask: net.CIDRMask(32, 32)}}, nil
		},
	)
	if cerr == nil {
		t.Fatal("collectHostAddrsFrom succeeded despite eth1.Addrs() error")
	}
}

func TestRefusedAddrErrorHintsAccurateAndPunctuated(t *testing.T) {
	hostIP := netip.MustParseAddr("198.51.100.9")
	ap, err := NewAddressPolicyWithHosts([]netip.Addr{hostIP})
	if err != nil {
		t.Fatalf("NewAddressPolicyWithHosts: %v", err)
	}

	// Always-refused non-LAN ranges must never suggest allowing explicitly and must end with '.'.
	for _, raw := range []string{"127.0.0.1", "169.254.169.254", "fd00:ec2::254", "198.51.100.9"} {
		err := ap.CheckAddrPolicy(netip.MustParseAddr(raw), false, nil)
		if err == nil {
			t.Fatalf("CheckAddrPolicy(%s) = nil, want error", raw)
		}
		msg := err.Error()
		if strings.Contains(msg, "allow the address explicitly") {
			t.Errorf("%s gave impossible explicit-allow hint: %q", raw, msg)
		}
		if !strings.Contains(msg, "Try: ") || !strings.HasSuffix(msg, ".") {
			t.Errorf("%s hint missing Try: or trailing full stop: %q", raw, msg)
		}
		if !strings.HasPrefix(msg, "grant: ") {
			t.Errorf("%s error prefix should be grant:, got: %q", raw, msg)
		}
	}

	// Private LAN range may suggest explicit allow and must end with '.'.
	lanIP := netip.AddrFrom4([4]byte{10, 0, 0, 5})
	lanErr := ap.CheckAddrPolicy(lanIP, false, nil)
	if lanErr == nil {
		t.Fatalf("CheckAddrPolicy(%s) = nil, want error", lanIP)
	}
	var refused *RefusedAddrError
	if !errors.As(lanErr, &refused) || !refused.LAN {
		t.Fatalf("LAN error = %#v, want *RefusedAddrError{LAN: true}", lanErr)
	}
	if !strings.Contains(lanErr.Error(), "allow the address explicitly") || !strings.HasSuffix(lanErr.Error(), ".") {
		t.Errorf("LAN error hint unexpected: %q", lanErr.Error())
	}
}

func TestCheckPrefixPolicyEmbeddedIPv4Ranges(t *testing.T) {
	hostIP := netip.MustParseAddr("198.51.100.42")
	ap, err := NewAddressPolicyWithHosts([]netip.Addr{hostIP})
	if err != nil {
		t.Fatalf("NewAddressPolicyWithHosts: %v", err)
	}

	builtinRefused := []string{
		"::fffe:0:0/95",       // encloses all of ::ffff:0:0/96
		"::fffe:0:0:0/79",     // encloses all of ::ffff:0:0:0/96
		"64:ff9b::a900:0/104", // base is public 169.0.0.0, encloses 169.254.0.0/16
		"64:ff9b::/95",        // encloses all of 64:ff9b::/96
	}
	for _, raw := range builtinRefused {
		pfx := netip.MustParsePrefix(raw)
		if err := ap.CheckPrefixPolicy(pfx, true, nil); err == nil {
			t.Errorf("CheckPrefixPolicy(%s, allowLAN=true) = nil, want refused", raw)
		}
		if res, err := CheckHost(raw, true, true); err != nil || !res.Private {
			t.Errorf("CheckHost(%s) = (%+v, %v), want Private=true", raw, res, err)
		}
	}
	if err := ap.CheckPrefixPolicy(netip.MustParsePrefix("64:ff9b::c633:6400/120"), true, nil); err == nil {
		t.Error("CheckPrefixPolicy(NAT64 enclosing hostIP) = nil, want refused")
	}

	// Pure public NAT64 and IPv4-mapped CIDRs remain permitted.
	for _, raw := range []string{"64:ff9b::5db8:d800/120", "::ffff:93.184.216.0/120"} {
		pfx := netip.MustParsePrefix(raw)
		if err := ap.CheckPrefixPolicy(pfx, false, nil); err != nil {
			t.Errorf("CheckPrefixPolicy(%s) = %v, want nil", raw, err)
		}
	}
}

func TestAddressPolicyPeriodicRefreshBacksOffOnError(t *testing.T) {
	hostIP := netip.MustParseAddr("198.51.100.42")
	calls := 0
	fail := false
	ap, err := NewAddressPolicyWithReader(func() ([]netip.Addr, error) {
		calls++
		if fail {
			return nil, errors.New("temporary failure")
		}
		return []netip.Addr{hostIP}, nil
	}, 40*time.Millisecond)
	if err != nil {
		t.Fatalf("NewAddressPolicyWithReader: %v", err)
	}
	if calls != 1 {
		t.Fatalf("initial calls = %d, want 1", calls)
	}

	// Force periodic refresh to become due and fail; subsequent immediate checks
	// must back off for refreshInterval instead of invoking reader on every call.
	fail = true
	time.Sleep(50 * time.Millisecond)
	for range 5 {
		if err := ap.CheckAddrPolicy(hostIP, true, nil); err == nil {
			t.Fatalf("host IP %s should stay refused while refresh fails", hostIP)
		}
	}
	if calls != 2 {
		t.Fatalf("calls after 5 checks during backoff = %d, want 2", calls)
	}
}
