//go:build linux

package guest

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/link"
)

func TestParseSockaddrIn(t *testing.T) {
	var raw [16]byte
	binary.NativeEndian.PutUint16(raw[0:2], unix.AF_INET)
	binary.BigEndian.PutUint16(raw[2:4], 443)
	copy(raw[4:8], []byte{198, 18, 0, 7})

	got, err := parseSockaddrIn(raw[:])
	if err != nil {
		t.Fatalf("parseSockaddrIn: %v", err)
	}
	want := netip.MustParseAddrPort("198.18.0.7:443")
	if got != want {
		t.Errorf("parseSockaddrIn = %v, want %v", got, want)
	}

	binary.NativeEndian.PutUint16(raw[0:2], unix.AF_INET6)
	if _, err := parseSockaddrIn(raw[:]); err == nil {
		t.Error("expected AF_INET6 sockaddr to be rejected")
	}
	if _, err := parseSockaddrIn(raw[:4]); err == nil {
		t.Error("expected truncated sockaddr to be rejected")
	}
}

func TestNetlinkMessageBuilders(t *testing.T) {
	dummy := buildNewLinkDummy("dummy0")
	if got := int(binary.NativeEndian.Uint32(dummy[0:4])); got != len(dummy) {
		t.Errorf("dummy msg len header = %d, actual %d", got, len(dummy))
	}
	if got := binary.NativeEndian.Uint16(dummy[4:6]); got != unix.RTM_NEWLINK {
		t.Errorf("dummy msg type = %d, want RTM_NEWLINK (%d)", got, unix.RTM_NEWLINK)
	}

	veth := buildNewLinkVeth("dummy0", "dummy0p")
	if got := int(binary.NativeEndian.Uint32(veth[0:4])); got != len(veth) {
		t.Errorf("veth msg len header = %d, actual %d", got, len(veth))
	}
	if got := binary.NativeEndian.Uint16(veth[4:6]); got != unix.RTM_NEWLINK {
		t.Errorf("veth msg type = %d, want RTM_NEWLINK", got)
	}

	addr := buildNewAddr(2, [4]byte{192, 0, 2, 1}, 30)
	if got := binary.NativeEndian.Uint16(addr[4:6]); got != unix.RTM_NEWADDR {
		t.Errorf("addr msg type = %d, want RTM_NEWADDR", got)
	}
	if addr[16] != unix.AF_INET || addr[17] != 30 {
		t.Errorf("ifaddrmsg family=%d prefixlen=%d, want AF_INET/30", addr[16], addr[17])
	}

	route := buildDefaultRoute(2)
	if got := binary.NativeEndian.Uint16(route[4:6]); got != unix.RTM_NEWROUTE {
		t.Errorf("route msg type = %d, want RTM_NEWROUTE", got)
	}
	if route[16] != unix.AF_INET || route[17] != 0 || route[20] != unix.RT_TABLE_MAIN {
		t.Errorf("rtmsg header mismatch: family=%d dstlen=%d table=%d", route[16], route[17], route[20])
	}
}

type testLinkOpener struct {
	sess *link.Session
}

func (o testLinkOpener) OpenEgress(ctx context.Context, hdr egress.StreamHeader) (*link.Stream, error) {
	return o.sess.Open(ctx, link.KindEgress, hdr)
}

func TestTransparentProxyCloseRefusedResetsClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	supConn, guestConn := net.Pipe()
	t.Cleanup(func() {
		_ = supConn.Close()
		_ = guestConn.Close()
	})
	supLink := link.New(supConn, link.Supervisor, link.Options{})
	guestLink := link.New(guestConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supLink.Close()
		_ = guestLink.Close()
	})

	tp, err := listenTransparentWith(ctx, testLinkOpener{sess: guestLink}, "127.0.0.1:0", func(net.Conn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("198.51.100.10:8443"), nil
	})
	if err != nil {
		t.Fatalf("listenTransparentWith: %v", err)
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		tp.Serve(ctx)
	}()
	t.Cleanup(func() {
		_ = tp.Close()
		<-serveDone
	})

	// Accept one transparent egress stream and immediately refuse it (close code 2).
	supErrCh := make(chan error, 1)
	go func() {
		st, aerr := supLink.Accept(ctx)
		if aerr != nil {
			supErrCh <- aerr
			return
		}
		supErrCh <- st.CloseRefused()
	}()

	d := net.Dialer{Timeout: 15 * time.Second}
	c, err := d.DialContext(ctx, "tcp4", tp.Addr().String())
	if err != nil {
		if errors.Is(err, syscall.ECONNRESET) {
			if serr := <-supErrCh; serr != nil {
				t.Fatalf("supervisor CloseRefused: %v", serr)
			}
			return
		}
		t.Fatalf("dial transparent proxy: %v", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))

	// Read without writing first: an early Write can consume and clear the
	// socket's pending ECONNRESET (making Read return io.EOF), and writing to
	// a peer that sent a plain FIN can itself elicit an RST and mask a bug.
	buf := make([]byte, 32)
	_, rerr := c.Read(buf)
	if rerr == nil {
		t.Fatal("expected TCP reset error from refused transparent stream, got nil")
	}
	if errors.Is(rerr, io.EOF) {
		t.Fatalf("expected TCP RST (ECONNRESET), got clean EOF")
	}
	if !errors.Is(rerr, syscall.ECONNRESET) {
		t.Fatalf("expected ECONNRESET on refused transparent flow, got %v", rerr)
	}
	if serr := <-supErrCh; serr != nil {
		t.Fatalf("supervisor CloseRefused: %v", serr)
	}
}
