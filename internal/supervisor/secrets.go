package supervisor

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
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
	exposedEnv, missing, err := s.splitAndArmSecrets(want, received)
	if err != nil {
		s.log.Error("arm bound secrets failed", "err", err)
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
		if !s.fullPeer(conn) {
			s.rejectSecretsPeerAsync(conn, deadline)
			continue
		}
		vals, err := s.readSecrets(conn, want, deadline)
		_ = conn.Close()
		if err == nil {
			s.log.Info("secrets received", "count", len(vals))
			return vals
		}
	}
}

func (s *Supervisor) rejectSecretsPeerAsync(conn net.Conn, deadline time.Time) {
	if !s.acquireLimitedConn() {
		_ = conn.Close()
		return
	}
	go func() {
		defer s.releaseLimitedConn()
		defer conn.Close()
		dl := time.Now().Add(200 * time.Millisecond)
		if deadline.Before(dl) {
			dl = deadline
		}
		_ = conn.SetWriteDeadline(dl)
		_ = proto.NewWriter(conn).WriteJSON(proto.TError, host.ErrInside())
	}()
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
		rejectDL := time.Now().Add(25 * time.Millisecond)
		if dl.Before(rejectDL) {
			rejectDL = dl
		}
		_ = conn.SetWriteDeadline(rejectDL)
		_ = w.WriteJSON(proto.TError, host.ErrInside())
		_ = conn.Close()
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

// splitAndArmSecrets separates SSH keys (held in supervisor memory by
// s.sshAgent), bound HTTP secrets (sent only to the egress process in memory),
// and explicitly exposed secrets (passed to the guest holder's env).
// Every bound secret and raw SSH key copy is cleared before returning.
// On error, missing lists every requested secret name that was not delivered.
func (s *Supervisor) splitAndArmSecrets(want []string, received map[string]api.Secret) (exposedEnv, missing []string, err error) {
	defer clear(received)
	sshSet := s.sshKeySet()
	boundMap := s.boundSecretMap()
	clsKey := s.classifierKeyName()
	delivered := make(map[string]bool, len(want))
	missingFrom := func() []string {
		var out []string
		for _, k := range want {
			if !delivered[k] {
				out = append(out, k)
			}
		}
		return out
	}

	armedJudge, jerr := s.armClassifierJudgeKey(received)
	if jerr != nil {
		return nil, missingFrom(), jerr
	}
	sshNames, nonSSH := s.partitionRequestedSecrets(want, received, sshSet, boundMap, clsKey, armedJudge, delivered)
	if _, perr := s.armSSHKeys(sshNames, received); perr != nil {
		return nil, missingFrom(), errors.New(perr.Message)
	}
	for _, name := range sshNames {
		delivered[name] = true
	}

	creds, _, exposedEnv, err := s.buildBoundCredentials(boundMap, nonSSH, received)
	defer clearBoundCredentials(creds)
	if err != nil {
		clear(exposedEnv)
		return nil, missingFrom(), err
	}
	for _, cred := range creds {
		s.rememberBoundCredential(cred)
	}
	if err := s.armEgressCredentials(creds, fmt.Sprintf("routes=%d", len(creds))); err != nil {
		clear(exposedEnv)
		return nil, missingFrom(), err
	}
	for _, name := range nonSSH {
		if _, ok := received[name]; ok {
			delivered[name] = true
		}
	}
	if missing := missingFrom(); len(missing) > 0 {
		return exposedEnv, missing, fmt.Errorf("requested secrets not armed: %s", strings.Join(missing, ", "))
	}
	return exposedEnv, nil, nil
}

func (s *Supervisor) partitionRequestedSecrets(
	want []string,
	received map[string]api.Secret,
	sshSet map[string]bool,
	boundMap map[string]api.SecretBind,
	clsKey, armedJudge string,
	delivered map[string]bool,
) (sshNames, nonSSH []string) {
	nonSSH = make([]string, 0, len(want))
	for _, name := range want {
		if sshSet[name] {
			if _, ok := received[name]; ok {
				sshNames = append(sshNames, name)
			}
			continue
		}
		// A classifier-only key stays strictly in egress memory unless it is
		// also bound to a gateway route or explicitly exposed.
		if clsKey != "" && name == clsKey {
			if _, isBound := boundMap[name]; !isBound && !s.isExposedSecret(name) {
				if armedJudge == name {
					delivered[name] = true
				}
				continue
			}
		}
		nonSSH = append(nonSSH, name)
	}
	return sshNames, nonSSH
}
