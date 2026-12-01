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
