package guest

import (
	"context"
	"net"
	"sync"
	"testing"
)

func TestStartLoopbackServicesDoesNotStartGoroutinesOnPartialBindFailure(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	dnsReadyCalled := false
	var wg sync.WaitGroup
	r := &runner{}
	_, err = startLoopbackServices(context.Background(), r, RunOptions{
		Proxy:           true,
		ProxyAddrs:      []string{"127.0.0.1:0"},
		DNSAddr:         "127.0.0.1:0",
		OnDNSReady:      func(net.Addr, net.Addr) { dnsReadyCalled = true },
		TransparentAddr: occupied.Addr().String(),
	}, &wg)
	if err == nil {
		t.Fatal("expected startLoopbackServices to fail on occupied transparent port")
	}
	if dnsReadyCalled {
		t.Fatal("OnDNSReady was called despite later Transparent bind failure; listeners must all bind before starting services")
	}
	wg.Wait()
}
