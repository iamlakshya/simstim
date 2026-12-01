package supervisor

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

func (s *Supervisor) secretsBeforeStart(restored bool) (secretEnv, notes []string) {
	if note := s.armHostSubscription(); note != "" {
		notes = append(notes, note)
	}
	want := s.m.Secrets
	s.setMissingSecrets(nil)
	if len(want) == 0 {
		return nil, notes
	}
	var received map[string]api.Secret
	if !restored {
		received = s.awaitSecrets(want, s.opt.SecretsWait)
	}
	if received == nil {
		s.setMissingSecrets(append([]string(nil), want...))
		notes = append(notes, host.MissingSecretsNote(want, restored))
		return nil, notes
	}
	s.rememberSecretMap(received)
	exposedEnv, err := s.splitAndArmSecrets(want, received)
	if err != nil {
		s.log.Error("arm bound secrets failed", "err", err)
		boundMap := s.boundSecretMap()
		sshSet := s.sshKeySet()
		var missing []string
		for _, k := range want {
			if _, ok := boundMap[k]; ok || sshSet[k] {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			s.setMissingSecrets(missing)
			notes = append(notes, host.MissingSecretsNote(missing, restored))
		}
	}
	return exposedEnv, notes
}

// setMissingSecrets records the secrets the session lacks. It holds s.mu,
// because the egress loop may already be saving the manifest (initEgress runs
// before secretsBeforeStart).
func (s *Supervisor) setMissingSecrets(names []string) {
	s.mu.Lock()
	s.m.MissingSecrets = names
	s.mu.Unlock()
}

func (s *Supervisor) awaitSecrets(want []string, timeout time.Duration) map[string]api.Secret {
	ul, ok := s.ln.(*net.UnixListener)
	if !ok {
		return nil
	}
	deadline := time.Now().Add(timeout)
	_ = ul.SetDeadline(deadline)
	defer func() { _ = ul.SetDeadline(time.Time{}) }()
	for {
		conn, err := ul.Accept()
		if err != nil {
			s.log.Warn("secrets did not arrive, starting without them", "waited", timeout)
			return nil
		}
		vals, err := s.readSecrets(conn, want, deadline)
		_ = conn.Close()
		if err == nil {
			s.log.Info("secrets received", "count", len(vals))
			return vals
		}
	}
}

func (s *Supervisor) readSecrets(conn net.Conn, want []string, deadline time.Time) (map[string]api.Secret, error) {
	dl := time.Now().Add(3 * time.Second)
	if deadline.Before(dl) {
		dl = deadline
	}
	_ = conn.SetDeadline(dl)
	r := bufio.NewReader(conn)
	w := proto.NewWriter(conn)
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		return nil, errors.New("no hello")
	}
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "supervisor",
	}); err != nil {
		return nil, err
	}
	if !s.fullPeer(conn) {
		s.serveLimited(conn, r, w)
		return nil, errors.New(host.ErrInside().Message)
	}
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.TRequest {
		return nil, errors.New("no request")
	}
	var req proto.Request
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return nil, fmt.Errorf("read secrets request: %w", err)
	}
	fail := func(code, msg string) error {
		writeResponseError(w, req.ID, code, msg, "Try again in a moment.")
		return errors.New(msg)
	}
	if req.Op != "secrets" {
		return nil, fail("starting", "the session is starting")
	}
	var msg host.SecretsPayload
	if err := json.Unmarshal(req.Args, &msg); err != nil {
		return nil, fail("bad_request", "the secrets are not valid JSON")
	}
	vals := make(map[string]api.Secret, len(want))
	for _, k := range want {
		v, ok := msg.Env[k]
		if !ok {
			return nil, fail("bad_request", "the secret "+k+" is missing")
		}
		vals[k] = v
	}
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{"ok":true}`)})
	return vals, nil
}
