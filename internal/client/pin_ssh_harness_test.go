package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

func genEd25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func genECDSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func genRSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// testSSHServer is an in-process OpenSSH-compatible server for testing real
// system ssh host-key verification and pinning without needing sshd.
type testSSHServer struct {
	addr        string
	port        int
	ln          net.Listener
	mu          sync.RWMutex
	signers     []ssh.Signer
	pubOut      string // returned when a client runs a command containing ssh_host_
	rejectAuth  bool
	onAuthCheck func()
	conns       map[net.Conn]struct{}
}

func newTestSSHServer(t *testing.T, signers ...ssh.Signer) *testSSHServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &testSSHServer{
		addr:    ln.Addr().String(),
		port:    ln.Addr().(*net.TCPAddr).Port,
		ln:      ln,
		signers: signers,
		conns:   make(map[net.Conn]struct{}),
	}
	t.Cleanup(func() {
		_ = ln.Close()
		srv.closeConns()
	})
	go srv.serve()
	return srv
}

func (s *testSSHServer) closeConns() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	clear(s.conns)
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *testSSHServer) setSigners(signers ...ssh.Signer) {
	s.mu.Lock()
	s.signers = signers
	s.mu.Unlock()
	// Close live connections (such as a ControlMaster) as a reinstalled
	// host or restarted sshd does, so the next ssh runs a fresh handshake.
	s.closeConns()
}

func (s *testSSHServer) setSignersNext(signers ...ssh.Signer) {
	s.mu.Lock()
	s.signers = signers
	s.mu.Unlock()
}

func (s *testSSHServer) setPubOut(out string) {
	s.mu.Lock()
	s.pubOut = out
	s.mu.Unlock()
}

func (s *testSSHServer) setRejectAuth(reject bool, onAuthCheck func()) {
	s.mu.Lock()
	s.rejectAuth = reject
	s.onAuthCheck = onAuthCheck
	s.mu.Unlock()
}

func (s *testSSHServer) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		go s.handle(c)
	}
}

func (s *testSSHServer) handle(raw net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, raw)
		s.mu.Unlock()
		_ = raw.Close()
	}()
	s.mu.RLock()
	signers := append([]ssh.Signer(nil), s.signers...)
	pubOut := s.pubOut
	rejectAuth := s.rejectAuth
	onAuthCheck := s.onAuthCheck
	s.mu.RUnlock()

	cfg := &ssh.ServerConfig{
		// Accept any public key auth for login tests, while rejecting "none"
		// auth so noAuthOpts stops cleanly after host-key verification.
		PublicKeyCallback: func(_ ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) {
			if onAuthCheck != nil {
				onAuthCheck()
			}
			if rejectAuth {
				return nil, ssh.ErrNoAuth
			}
			return &ssh.Permissions{}, nil
		},
	}
	for _, sig := range signers {
		cfg.AddHostKey(sig)
	}
	sc, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, requests, err := nc.Accept()
		if err != nil {
			return
		}
		go func(ch ssh.Channel, reqs <-chan *ssh.Request) {
			defer ch.Close()
			for r := range reqs {
				if r.Type != "exec" {
					if r.WantReply {
						_ = r.Reply(false, nil)
					}
					continue
				}
				var payload struct{ Cmd string }
				_ = ssh.Unmarshal(r.Payload, &payload)
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
				if strings.Contains(payload.Cmd, "ssh_host_") && pubOut != "" {
					_, _ = ch.Write([]byte(pubOut))
				} else if strings.Contains(payload.Cmd, "echo ok") {
					_, _ = ch.Write([]byte("ok\n"))
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				return
			}
		}(ch, requests)
	}
}

// writeClientKey creates a throwaway Ed25519 client identity for real ssh tests.
func writeClientKey(t *testing.T, dir string) string {
	t.Helper()
	keyPath := filepath.Join(dir, "id_test")
	out, err := execCommand("ssh-keygen", "-t", "ed25519", "-N", "", "-f", keyPath, "-q").CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	return keyPath
}

func execCommand(name string, args ...string) *exec.Cmd {
	return exec.CommandContext(context.Background(), name, args...)
}
