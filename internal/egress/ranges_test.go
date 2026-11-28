package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func ip4(a, b, c, d byte) netip.Addr {
	return netip.AddrFrom4([4]byte{a, b, c, d})
}

func ip4In6Mapped(a, b, c, d byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d})
}

func ip4In6Translated(a, b, c, d byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, a, b, c, d})
}

func ip4In6Compat(a, b, c, d byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d})
}

func nat64Addr(a, b, c, d byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d})
}

func nat64LocalAddr(a, b, c, d byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0x00, 0x64, 0xff, 0x9b, 0x00, 0x01, 0, 0, 0, 0, 0, 0, a, b, c, d})
}

func sixToFourAddr(a, b, c, d byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0x20, 0x02, a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
}

func teredoAddr(srv [4]byte, cli [4]byte) netip.Addr {
	return netip.AddrFrom16([16]byte{
		0x20, 0x01, 0x00, 0x00,
		srv[0], srv[1], srv[2], srv[3],
		0x00, 0x00, 0xff, 0xff,
		^cli[0], ^cli[1], ^cli[2], ^cli[3],
	})
}

// TestAddressPolicySmokescreenCases covers spec 7.2 and Stripe smokescreen's
// private, special, link-local, metadata, NAT64, 6to4, Teredo and host-address
// refusal cases.
func TestAddressPolicySmokescreenCases(t *testing.T) {
	hostPublicV4 := ip4(203, 0, 113, 42)
	hostPublicV6 := netip.MustParseAddr("2001:4860:4860::4242")
	ap, err := NewAddressPolicyWithHosts([]netip.Addr{hostPublicV4, hostPublicV6})
	if err != nil {
		t.Fatal(err)
	}

	allowed := []struct {
		name string
		addr netip.Addr
	}{
		{"public v4 cloudflare", ip4(1, 1, 1, 1)},
		{"public v4 google", ip4(8, 8, 8, 8)},
		{"public v4 example", ip4(93, 184, 216, 34)},
		{"just below rfc1918 172.16", ip4(172, 15, 255, 255)},
		{"just above rfc1918 172.31", ip4(172, 32, 0, 1)},
		{"just below cgnat", ip4(100, 63, 255, 255)},
		{"just above cgnat", ip4(100, 128, 0, 1)},
		{"public v6", netip.MustParseAddr("2606:4700:4700::1111")},
		{"ipv4-mapped public", ip4In6Mapped(1, 1, 1, 1)},
		{"nat64 well-known public", nat64Addr(1, 1, 1, 1)},
	}
	for _, tc := range allowed {
		if err := ap.CheckAddr(tc.addr, nil); err != nil {
			t.Errorf("CheckAddr(%s = %s) = %v, want nil", tc.name, tc.addr, err)
		}
	}

	refused := []struct {
		name string
		addr netip.Addr
	}{
		// Basic IPv4 special & private ranges.
		{"unspecified v4", ip4(0, 0, 0, 0)},
		{"this network v4", ip4(0, 1, 2, 3)},
		{"rfc1918 10/8 start", ip4(10, 0, 0, 1)},
		{"rfc1918 10/8 end", ip4(10, 255, 255, 254)},
		{"rfc1918 172.16/12 start", ip4(172, 16, 0, 1)},
		{"rfc1918 172.16/12 end", ip4(172, 31, 255, 254)},
		{"rfc1918 192.168/16", ip4(192, 168, 1, 1)},
		{"cgnat start", ip4(100, 64, 0, 1)},
		{"cgnat end", ip4(100, 127, 255, 254)},
		{"loopback v4", ip4(127, 0, 0, 1)},
		{"loopback v4 alt", ip4(127, 0, 0, 53)},
		{"link-local v4", ip4(169, 254, 0, 1)},
		{"cloud imds v4", ip4(169, 254, 169, 254)},
		{"ecs metadata v4", ip4(169, 254, 170, 2)},
		{"ietf protocol v4", ip4(192, 0, 0, 1)},
		{"benchmark/synthetic v4", ip4(198, 18, 0, 1)},
		{"benchmark/synthetic v4 upper", ip4(198, 19, 255, 254)},
		{"multicast v4", ip4(224, 0, 0, 1)},
		{"reserved v4", ip4(240, 0, 0, 1)},
		{"broadcast v4", ip4(255, 255, 255, 255)},

		// Basic IPv6 special & private ranges.
		{"unspecified v6", netip.MustParseAddr("::")},
		{"loopback v6", netip.MustParseAddr("::1")},
		{"discard v6", netip.MustParseAddr("100::1")},
		{"ula fc00", netip.MustParseAddr("fc00::1")},
		{"ula fd00", netip.MustParseAddr("fd12:3456:789a::1")},
		{"aws imds v6", netip.MustParseAddr("fd00:ec2::254")},
		{"link-local v6", netip.MustParseAddr("fe80::1")},
		{"link-local v6 with zone", netip.MustParseAddr("fe80::1%eth0")},
		{"deprecated site-local v6", netip.MustParseAddr("fec0::1")},
		{"multicast v6", netip.MustParseAddr("ff02::1")},

		// Embedded IPv4 in IPv6: mapped, translated, compatible, NAT64, 6to4, Teredo.
		{"v4-mapped loopback", ip4In6Mapped(127, 0, 0, 1)},
		{"v4-mapped metadata", ip4In6Mapped(169, 254, 169, 254)},
		{"v4-mapped rfc1918", ip4In6Mapped(10, 0, 0, 1)},
		{"v4-mapped cgnat", ip4In6Mapped(100, 64, 0, 1)},
		{"v4-mapped host own", ip4In6Mapped(203, 0, 113, 42)},
		{"v4-translated loopback", ip4In6Translated(127, 0, 0, 1)},
		{"v4-translated public", ip4In6Translated(1, 1, 1, 1)},
		{"v4-compatible loopback", ip4In6Compat(127, 0, 0, 1)},
		{"v4-compatible public", ip4In6Compat(1, 1, 1, 1)},
		{"nat64 loopback", nat64Addr(127, 0, 0, 1)},
		{"nat64 metadata", nat64Addr(169, 254, 169, 254)},
		{"nat64 rfc1918", nat64Addr(192, 168, 1, 1)},
		{"nat64 cgnat", nat64Addr(100, 64, 1, 1)},
		{"nat64 host own", nat64Addr(203, 0, 113, 42)},
		{"nat64 local-use rfc8215", nat64LocalAddr(1, 1, 1, 1)},
		{"6to4 loopback", sixToFourAddr(127, 0, 0, 1)},
		{"6to4 metadata", sixToFourAddr(169, 254, 169, 254)},
		{"6to4 rfc1918 10/8", sixToFourAddr(10, 0, 0, 1)},
		{"6to4 rfc1918 192.168/16", sixToFourAddr(192, 168, 0, 1)},
		{"6to4 host own", sixToFourAddr(203, 0, 113, 42)},
		{"6to4 public prefix", sixToFourAddr(1, 1, 1, 1)},
		{"teredo client loopback", teredoAddr([4]byte{8, 8, 8, 8}, [4]byte{127, 0, 0, 1})},
		{"teredo client metadata", teredoAddr([4]byte{8, 8, 8, 8}, [4]byte{169, 254, 169, 254})},
		{"teredo client rfc1918", teredoAddr([4]byte{8, 8, 8, 8}, [4]byte{10, 0, 0, 1})},
		{"teredo server rfc1918", teredoAddr([4]byte{192, 168, 1, 1}, [4]byte{1, 1, 1, 1})},
		{"teredo public prefix", teredoAddr([4]byte{8, 8, 8, 8}, [4]byte{1, 1, 1, 1})},

		// Host's own addresses.
		{"host own v4", hostPublicV4},
		{"host own v6", hostPublicV6},
	}
	for _, tc := range refused {
		var refusedErr *RefusedAddrError
		err := ap.CheckAddr(tc.addr, nil)
		if !errors.As(err, &refusedErr) {
			t.Errorf("CheckAddr(%s = %s) = %v, want *RefusedAddrError", tc.name, tc.addr, err)
		}
	}

	// Explicit IP grant overrides a refused range.
	if err := ap.CheckAddr(ip4(10, 1, 2, 3), func(a netip.Addr) bool {
		return a == ip4(10, 1, 2, 3)
	}); err != nil {
		t.Errorf("explicit IP grant should pass: %v", err)
	}
}

type sequenceResolver struct {
	calls   atomic.Int32
	answers [][]netip.Addr
}

func (r *sequenceResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	i := int(r.calls.Add(1)) - 1
	if i >= len(r.answers) {
		i = len(r.answers) - 1
	}
	return r.answers[i], nil
}

// TestDNSRebindingNeverDialsMetadata proves P1.7's rebinding requirement:
// a name whose first lookup gives a public address and whose second lookup
// gives the metadata address is resolved once and never dialled at metadata.
func TestDNSRebindingNeverDialsMetadata(t *testing.T) {
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{Sandbox: SandboxConfig{Preset: PresetOpen}})
	if err != nil {
		t.Fatal(err)
	}

	pub := ip4(93, 184, 216, 34)
	imds := ip4(169, 254, 169, 254)
	res := &sequenceResolver{answers: [][]netip.Addr{{pub}, {imds}}}

	var dialed []string
	sd := &SafeDialer{
		Addrs:    ap,
		Engine:   eng,
		Resolver: res,
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}

	addrs, err := sd.ResolveAndCheck(context.Background(), "rebind.example", 443)
	if err != nil {
		t.Fatalf("ResolveAndCheck: %v", err)
	}
	ctx := withCheckedAddrs(context.Background(), addrs)
	conn, err := sd.DialContext(ctx, "tcp", "rebind.example:443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()

	if got := res.calls.Load(); got != 1 {
		t.Errorf("resolver called %d times, want 1", got)
	}
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
		t.Errorf("dialed = %v, want [93.184.216.34:443]", dialed)
	}

	// Mixed answer containing both a public IP and metadata fails closed.
	mixedRes := &sequenceResolver{answers: [][]netip.Addr{{pub, imds}}}
	sd.Resolver = mixedRes
	if _, err := sd.ResolveAndCheck(context.Background(), "mixed.example", 443); err == nil {
		t.Fatal("mixed public+metadata resolution must fail closed")
	}
}

// TestAddressPolicyOpenLANAndAlwaysRefused verifies decision 0060:
// LAN ranges (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7) are allowed
// when allowLAN is true, while loopback, link-local, metadata (including
// fd00:ec2::254), unspecified, multicast, broadcast, synthetic DNS (198.18/15),
// transition prefixes and the host's own interface addresses stay refused.
func TestAddressPolicyOpenLANAndAlwaysRefused(t *testing.T) {
	hostLANv4 := ip4(10, 128, 0, 5)
	hostLANv4Home := ip4(192, 168, 1, 10)
	hostULAv6 := netip.MustParseAddr("fd12:3456:789a::10")
	ap, err := NewAddressPolicyWithHosts([]netip.Addr{hostLANv4, hostLANv4Home, hostULAv6})
	if err != nil {
		t.Fatal(err)
	}

	lanPeers := []struct {
		name string
		addr netip.Addr
	}{
		{"rfc1918 10/8 peer", ip4(10, 128, 0, 1)},
		{"rfc1918 172.16/12 peer", ip4(172, 16, 0, 5)},
		{"rfc1918 192.168/16 peer", ip4(192, 168, 1, 1)},
		{"cgnat 100.64/10 peer", ip4(100, 64, 0, 1)},
		{"ipv6 ula peer", netip.MustParseAddr("fd12:3456:789a::1")},
		{"ipv4-mapped lan peer", ip4In6Mapped(192, 168, 1, 1)},
		{"nat64 lan peer", nat64Addr(10, 0, 0, 2)},
	}
	for _, tc := range lanPeers {
		if err := ap.CheckAddrPolicy(tc.addr, true, nil); err != nil {
			t.Errorf("allowLAN=true CheckAddrPolicy(%s = %s) = %v, want nil", tc.name, tc.addr, err)
		}
		var refusedErr *RefusedAddrError
		if err := ap.CheckAddrPolicy(tc.addr, false, nil); !errors.As(err, &refusedErr) {
			t.Errorf("allowLAN=false CheckAddrPolicy(%s = %s) = %v, want *RefusedAddrError", tc.name, tc.addr, err)
		}
	}

	alwaysRefused := []struct {
		name string
		addr netip.Addr
	}{
		{"host own 10/8", hostLANv4},
		{"host own 192.168/16", hostLANv4Home},
		{"host own ula v6", hostULAv6},
		{"v4-mapped host own", ip4In6Mapped(10, 128, 0, 5)},
		{"nat64 host own", nat64Addr(10, 128, 0, 5)},
		{"loopback v4", ip4(127, 0, 0, 1)},
		{"loopback v6", netip.MustParseAddr("::1")},
		{"link-local v4", ip4(169, 254, 0, 1)},
		{"cloud imds v4", ip4(169, 254, 169, 254)},
		{"cloud imds v6 (inside fc00::/7)", netip.MustParseAddr("fd00:ec2::254")},
		{"link-local v6", netip.MustParseAddr("fe80::1")},
		{"unspecified v4", ip4(0, 0, 0, 0)},
		{"unspecified v6", netip.MustParseAddr("::")},
		{"synthetic dns 198.18/15", ip4(198, 18, 0, 1)},
		{"synthetic dns upper", ip4(198, 19, 255, 254)},
		{"multicast v4", ip4(224, 0, 0, 1)},
		{"broadcast v4", ip4(255, 255, 255, 255)},
		{"multicast v6", netip.MustParseAddr("ff02::1")},
		{"6to4 lan", sixToFourAddr(10, 0, 0, 1)},
		{"teredo lan", teredoAddr([4]byte{8, 8, 8, 8}, [4]byte{10, 0, 0, 1})},
		{"v4-translated lan", ip4In6Translated(10, 0, 0, 1)},
		{"v4-compatible lan", ip4In6Compat(10, 0, 0, 1)},
	}
	for _, tc := range alwaysRefused {
		var refusedErr *RefusedAddrError
		if err := ap.CheckAddrPolicy(tc.addr, true, nil); !errors.As(err, &refusedErr) {
			t.Errorf("allowLAN=true CheckAddrPolicy(%s = %s) = %v, want *RefusedAddrError", tc.name, tc.addr, err)
		}
	}
	// Host's own interface address stays refused even if an explicit CIDR allow covers its subnet.
	var refusedErr *RefusedAddrError
	if err := ap.CheckAddrPolicy(hostLANv4, true, func(netip.Addr) bool { return true }); !errors.As(err, &refusedErr) {
		t.Errorf("host own address %s must stay refused even under explicit CIDR allow: got %v", hostLANv4, err)
	}
}

// TestSafeDialerDefaultOpenLANAndHostInterfaceRefusal proves that dialing a
// host's own interface address is refused under the default open preset, while
// non-host LAN peers succeed under default open + network.lan=true and are
// refused under network.lan=false, balanced and locked.
func TestSafeDialerDefaultOpenLANAndHostInterfaceRefusal(t *testing.T) {
	// 1. Real net.Interfaces() host addresses via NewAddressPolicy() are refused.
	realAP, err := NewAddressPolicy()
	if err != nil {
		t.Fatal(err)
	}
	defEng, err := NewEngine(Config{Session: "box/default"})
	if err != nil {
		t.Fatal(err)
	}
	var dialCount atomic.Int32
	realSD := &SafeDialer{
		Addrs:  realAP,
		Engine: defEng,
		Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialCount.Add(1)
			return nil, errors.New("should not dial")
		},
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	checkedReal := 0
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			clean := addr.WithZone("").Unmap()
			checkedReal++
			var refusedErr *RefusedAddrError
			if _, err := realSD.DialContext(context.Background(), "tcp", netip.AddrPortFrom(clean, 22).String()); !errors.As(err, &refusedErr) {
				t.Errorf("DialContext(host iface %s:22) = %v, want *RefusedAddrError", clean, err)
			}
		}
	}
	if checkedReal == 0 {
		t.Fatal("expected at least one local interface address from net.Interfaces()")
	}
	if dialCount.Load() != 0 {
		t.Fatalf("Dial was invoked %d times for host interface addresses, want 0", dialCount.Load())
	}

	// 2. Deterministic preset + network.lan matrix.
	hostIP := ip4(10, 128, 0, 5)
	lanPeer := ip4(10, 128, 0, 1)
	ap, err := NewAddressPolicyWithHosts([]netip.Addr{hostIP})
	if err != nil {
		t.Fatal(err)
	}
	res := &sequenceResolver{answers: [][]netip.Addr{{lanPeer}}}
	dialOK := func(_ context.Context, _, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	// Default (preset=open, network.lan=true): LAN peer succeeds, host own IP refused.
	peerTarget := netip.AddrPortFrom(lanPeer, 22).String()
	hostTarget := netip.AddrPortFrom(hostIP, 22).String()
	sdDefault := &SafeDialer{Addrs: ap, Engine: defEng, Resolver: res, Dial: dialOK}
	if c, err := sdDefault.DialContext(context.Background(), "tcp", peerTarget); err != nil {
		t.Fatalf("default open+lan DialContext(%s) = %v, want nil", peerTarget, err)
	} else {
		_ = c.Close()
	}
	if c, err := sdDefault.DialContext(context.Background(), "tcp", "router.lan:22"); err != nil {
		t.Fatalf("default open+lan DialContext(router.lan:22) = %v, want nil", err)
	} else {
		_ = c.Close()
	}
	var refusedErr *RefusedAddrError
	if _, err := sdDefault.DialContext(context.Background(), "tcp", hostTarget); !errors.As(err, &refusedErr) || !strings.Contains(err.Error(), "host's own address") {
		t.Fatalf("default open+lan DialContext(host own %s) = %v, want host's own address refusal", hostTarget, err)
	}
	// DNS name resolving to host's own IP is also refused.
	hostRes := &sequenceResolver{answers: [][]netip.Addr{{hostIP}}}
	sdHostName := &SafeDialer{Addrs: ap, Engine: defEng, Resolver: hostRes, Dial: dialOK}
	if _, err := sdHostName.DialContext(context.Background(), "tcp", "self.lan:22"); !errors.As(err, &refusedErr) {
		t.Fatalf("DialContext(self.lan -> host IP) = %v, want *RefusedAddrError", err)
	}

	// network.lan = false under open refuses LAN peers again.
	lanFalse := false
	engNoLAN, err := NewEngine(Config{Sandbox: SandboxConfig{Preset: PresetOpen}, Network: NetworkConfig{LAN: &lanFalse}})
	if err != nil {
		t.Fatal(err)
	}
	sdNoLAN := &SafeDialer{Addrs: ap, Engine: engNoLAN, Resolver: res, Dial: dialOK}
	if _, err := sdNoLAN.DialContext(context.Background(), "tcp", peerTarget); !errors.As(err, &refusedErr) {
		t.Fatalf("open + network.lan=false DialContext(%s) = %v, want *RefusedAddrError", peerTarget, err)
	}

	// balanced and locked refuse LAN even when network.lan = true unless explicitly allowed.
	lanTrue := true
	for _, preset := range []Preset{PresetBalanced, PresetLocked} {
		eng, err := NewEngine(Config{Sandbox: SandboxConfig{Preset: preset}, Network: NetworkConfig{LAN: &lanTrue}})
		if err != nil {
			t.Fatal(err)
		}
		sd := &SafeDialer{Addrs: ap, Engine: eng, Resolver: res, Dial: dialOK}
		if _, err := sd.DialContext(context.Background(), "tcp", peerTarget); !errors.As(err, &refusedErr) {
			t.Errorf("%s + lan=true DialContext(%s) = %v, want *RefusedAddrError", preset, peerTarget, err)
		}
	}

	// network.deny CIDR blocks a hostname resolving to a denied LAN IP even under open+lan.
	denyCIDR := netip.PrefixFrom(ip4(10, 128, 0, 0), 24).String()
	engDenyLAN, err := NewEngine(Config{Network: NetworkConfig{Deny: []string{denyCIDR}}})
	if err != nil {
		t.Fatal(err)
	}
	sdDeny := &SafeDialer{Addrs: ap, Engine: engDenyLAN, Resolver: res, Dial: dialOK}
	if _, err := sdDeny.DialContext(context.Background(), "tcp", "router.lan:22"); !errors.As(err, &refusedErr) {
		t.Fatalf("open + deny %s DialContext(router.lan) = %v, want *RefusedAddrError", denyCIDR, err)
	}
}

// TestAddressPolicyRefreshOnReloadAndPeriodicTick proves host interface
// addresses are refreshed immediately on policy.reload / policy.replace and
// periodically on the background ticker.
func TestAddressPolicyRefreshOnReloadAndPeriodicTick(t *testing.T) {
	ipA := ip4(10, 20, 30, 1)
	ipB := ip4(10, 20, 30, 2)
	ipC := ip4(10, 20, 30, 3)
	ipD := ip4(10, 20, 30, 4)
	var (
		mu    sync.Mutex
		addrs = []netip.Addr{ipA}
	)
	reader := func() ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		return append([]netip.Addr(nil), addrs...), nil
	}
	ap, err := NewAddressPolicyWithReader(reader, 25*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	supConn, egConn := net.Pipe()
	egDone := make(chan error, 1)
	go func() {
		egDone <- RunOnConn(ctx, "refresh-test", egConn, &ServerOptions{Addrs: ap})
	}()
	cli, err := NewClient(ctx, supConn, StartArgs{Session: "host/refresh"}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() {
		cancel()
		_ = cli.Close()
		<-egDone
	}()

	// Initially ipA is refused (host own), while ipB/ipC/ipD are allowed LAN peers.
	if err := ap.CheckAddrPolicy(ipA, true, nil); err == nil {
		t.Fatalf("initial host addr %s should be refused", ipA)
	}
	if err := ap.CheckAddrPolicy(ipB, true, nil); err != nil {
		t.Fatalf("initial peer %s should be allowed: %v", ipB, err)
	}

	// Add ipB as a host interface and trigger policy.reload -> refused immediately.
	mu.Lock()
	addrs = append(addrs, ipB)
	mu.Unlock()
	if err := cli.Reload(ctx, "[sandbox]\npreset = \"open\"\n"); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	var refusedErr *RefusedAddrError
	if err := ap.CheckAddrPolicy(ipB, true, nil); !errors.As(err, &refusedErr) {
		t.Fatalf("after Reload, new host addr %s = %v, want *RefusedAddrError", ipB, err)
	}

	// Add ipC and verify policy.replace alias also refreshes immediately.
	mu.Lock()
	addrs = append(addrs, ipC)
	mu.Unlock()
	if _, err := cli.call(ctx, "policy.replace", ReloadArgs{PolicyTOML: "[sandbox]\npreset = \"open\"\n"}); err != nil {
		t.Fatalf("policy.replace: %v", err)
	}
	if err := ap.CheckAddrPolicy(ipC, true, nil); !errors.As(err, &refusedErr) {
		t.Fatalf("after policy.replace, new host addr %s = %v, want *RefusedAddrError", ipC, err)
	}

	// Add ipD without reloading -> periodic ticker picks it up automatically.
	mu.Lock()
	addrs = append(addrs, ipD)
	mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := ap.CheckAddrPolicy(ipD, true, nil); errors.As(err, &refusedErr) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("periodic host-interface refresh did not pick up %s within 2s", ipD)
}
