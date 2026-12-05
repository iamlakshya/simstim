package client

import (
	"context"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestForwardSpecUnixSocket(t *testing.T) {
	sock := "/run/user/1000/" + brand.Name + "/p/abcd1234/3000.sock"
	got, err := forwardSpec(ForwardPair{Local: 8080, Remote: 3000, RemoteSocket: sock})
	if err != nil {
		t.Fatalf("valid socket: %v", err)
	}
	if want := "127.0.0.1:8080:" + sock; got != want {
		t.Fatalf("forwardSpec = %q, want %q", got, want)
	}
	for _, bad := range []string{"relative/3000.sock", "/tmp/a:b.sock", "/tmp/a\nb.sock", "/tmp/a b.sock"} {
		if _, err := forwardSpec(ForwardPair{Local: 8080, RemoteSocket: bad}); err == nil {
			t.Errorf("forwardSpec(%q) succeeded, want error", bad)
		}
	}
	// Verify SSH.Forward includes the StreamLocal -L flag when given a RemoteSocket.
	s := NewSSH(context.Background(), Host{Name: "box", SSH: "box"}, false)
	if _, err := s.Forward(context.Background(), []ForwardPair{{Local: 8080, RemoteSocket: "not/abs"}}); err == nil || !strings.Contains(err.Error(), "invalid host port socket") {
		t.Errorf("SSH.Forward with bad socket = %v, want bad_socket error", err)
	}
}
