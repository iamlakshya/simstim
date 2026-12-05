package supervisor

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/iamlakshya/simstim/internal/link"
)

const sessionBindExtension = "session-bind@openssh.com"

type loadedSSHKey struct {
	name        string
	pub         ssh.PublicKey
	pubBlob     []byte
	fingerprint string
	signer      ssh.Signer
	rawKey      any
}

// sshAgentStore holds named SSH private keys strictly in supervisor memory
// (decision 0032, isolation spec 7.9). Private material is zeroized on Close.
type sshAgentStore struct {
	mu   sync.RWMutex
	keys []loadedSSHKey
}

func newSSHAgentStore() *sshAgentStore {
	return &sshAgentStore{}
}

// Arm parses an OpenSSH/PEM private key into memory under name, replacing any
// existing entry with the same name. It returns the key's SHA-256 fingerprint.
func (st *sshAgentStore) Arm(name string, raw []byte) (string, error) {
	buf := slices.Clone(raw)
	defer clear(buf)
	rawKey, err := ssh.ParseRawPrivateKey(buf)
	if err != nil {
		return "", fmt.Errorf("parse SSH key %s: %w", name, err)
	}
	signer, err := ssh.NewSignerFromKey(rawKey)
	if err != nil {
		zeroPrivateKey(rawKey)
		return "", fmt.Errorf("build SSH signer for %s: %w", name, err)
	}
	pub := signer.PublicKey()
	entry := loadedSSHKey{
		name:        name,
		pub:         pub,
		pubBlob:     pub.Marshal(),
		fingerprint: ssh.FingerprintSHA256(pub),
		signer:      signer,
		rawKey:      rawKey,
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	for i := range st.keys {
		if st.keys[i].name == name {
			zeroPrivateKey(st.keys[i].rawKey)
			st.keys[i] = entry
			return entry.fingerprint, nil
		}
	}
	st.keys = append(st.keys, entry)
	return entry.fingerprint, nil
}

// Close zeroes all in-memory private key material and empties the store.
func (st *sshAgentStore) Close() {
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for i := range st.keys {
		zeroPrivateKey(st.keys[i].rawKey)
		st.keys[i].rawKey = nil
		st.keys[i].signer = nil
	}
	clear(st.keys)
	st.keys = nil
}

func (st *sshAgentStore) list() []*agent.Key {
	if st == nil {
		return nil
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	out := make([]*agent.Key, 0, len(st.keys))
	for _, k := range st.keys {
		out = append(out, &agent.Key{
			Format:  k.pub.Type(),
			Blob:    slices.Clone(k.pubBlob),
			Comment: k.name,
		})
	}
	return out
}

func (st *sshAgentStore) sign(pub ssh.PublicKey, data []byte, flags agent.SignatureFlags) (name, fingerprint string, sig *ssh.Signature, err error) {
	if st == nil || pub == nil {
		return "", "", nil, errors.New("ssh agent: key not found")
	}
	wantBlob := pub.Marshal()
	st.mu.RLock()
	defer st.mu.RUnlock()
	var match *loadedSSHKey
	for i := range st.keys {
		if bytes.Equal(st.keys[i].pubBlob, wantBlob) {
			k := st.keys[i]
			match = &k
			break
		}
	}
	if match == nil {
		return "", "", nil, errors.New("ssh agent: key not found")
	}
	algo := ""
	if match.pub.Type() == ssh.KeyAlgoRSA {
		switch {
		case flags&agent.SignatureFlagRsaSha512 != 0:
			algo = ssh.KeyAlgoRSASHA512
		case flags&agent.SignatureFlagRsaSha256 != 0:
			algo = ssh.KeyAlgoRSASHA256
		}
	}
	if algo != "" {
		if as, ok := match.signer.(ssh.AlgorithmSigner); ok {
			sig, err = as.SignWithAlgorithm(rand.Reader, data, algo)
			if err != nil {
				return "", "", nil, fmt.Errorf("ssh agent sign: %w", err)
			}
			return match.name, match.fingerprint, sig, nil
		}
	}
	sig, err = match.signer.Sign(rand.Reader, data)
	if err != nil {
		return "", "", nil, fmt.Errorf("ssh agent sign: %w", err)
	}
	return match.name, match.fingerprint, sig, nil
}

func zeroBigInt(v *big.Int) {
	if v != nil {
		clear(v.Bits())
		v.SetInt64(0)
	}
}

func zeroPrivateKey(raw any) {
	switch k := raw.(type) {
	case *ed25519.PrivateKey:
		if k != nil {
			clear(*k)
		}
	case ed25519.PrivateKey:
		clear(k)
	case *ecdsa.PrivateKey:
		//nolint:staticcheck // SA1019: zeroize deprecated scalar memory on teardown
		if k != nil {
			//nolint:staticcheck // SA1019: zeroize deprecated scalar memory on teardown
			zeroBigInt(k.D)
		}
	case *rsa.PrivateKey:
		if k != nil {
			zeroBigInt(k.D)
			for _, p := range k.Primes {
				zeroBigInt(p)
			}
			zeroBigInt(k.Precomputed.Dp)
			zeroBigInt(k.Precomputed.Dq)
			zeroBigInt(k.Precomputed.Qinv)
			//nolint:staticcheck // SA1019: zeroize deprecated CRT memory on teardown
			crt := k.Precomputed.CRTValues
			for i := range crt {
				zeroBigInt(crt[i].Exp)
				zeroBigInt(crt[i].Coeff)
				zeroBigInt(crt[i].R)
			}
			clear(crt)
		}
	}
}

type sshSignAudit struct {
	Key         string `json:"key"`
	Fingerprint string `json:"fingerprint"`
	Algorithm   string `json:"algorithm,omitempty"`
	HostKey     string `json:"host_key,omitempty"`
	HostKeyType string `json:"host_key_type,omitempty"`
}

// sessionSSHAgent serves one guest agent stream via x/crypto/ssh/agent.ServeAgent.
// It answers only List, Sign/SignWithFlags and the session-bind@openssh.com
// extension (used solely to record the server's host key in the audit log).
// Every mutating operation and every other extension is refused (spec 7.9).
type sessionSSHAgent struct {
	store     *sshAgentStore
	audit     *auditLog
	sessionID string

	mu               sync.Mutex
	boundHostKey     string
	boundHostKeyType string
}

var _ agent.ExtendedAgent = (*sessionSSHAgent)(nil)

func (a *sessionSSHAgent) List() ([]*agent.Key, error) {
	return a.store.list(), nil
}

func (a *sessionSSHAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *sessionSSHAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	name, fp, sig, err := a.store.sign(key, data, flags)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	hostKey := a.boundHostKey
	hostKeyType := a.boundHostKeyType
	a.mu.Unlock()

	detail, _ := json.Marshal(sshSignAudit{
		Key:         name,
		Fingerprint: fp,
		Algorithm:   sig.Format,
		HostKey:     hostKey,
		HostKeyType: hostKeyType,
	})
	a.audit.Record(AuditEntry{
		Event:   "ssh_sign",
		Session: a.sessionID,
		Detail:  string(detail),
	})
	return sig, nil
}

func (a *sessionSSHAgent) Add(agent.AddedKey) error {
	return errors.New("ssh agent: adding keys is refused")
}

func (a *sessionSSHAgent) Remove(ssh.PublicKey) error {
	return errors.New("ssh agent: removing keys is refused")
}

func (a *sessionSSHAgent) RemoveAll() error {
	return errors.New("ssh agent: removing keys is refused")
}

func (a *sessionSSHAgent) Lock([]byte) error {
	return errors.New("ssh agent: locking is refused")
}

func (a *sessionSSHAgent) Unlock([]byte) error {
	return errors.New("ssh agent: unlocking is refused")
}

func (a *sessionSSHAgent) Signers() ([]ssh.Signer, error) {
	return nil, errors.New("ssh agent: raw signers are not exposed")
}

// Extension accepts only OpenSSH's session-bind@openssh.com extension
// (PROTOCOL.agent section 4.7) to record the verified server host key for
// subsequent signature audit lines, and refuses every other extension.
func (a *sessionSSHAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType != sessionBindExtension {
		return nil, agent.ErrExtensionUnsupported
	}
	var bind struct {
		HostKey      []byte
		SessionID    []byte
		Signature    []byte
		IsForwarding bool
	}
	if err := ssh.Unmarshal(contents, &bind); err != nil {
		return nil, fmt.Errorf("ssh agent: decode %s: %w", sessionBindExtension, err)
	}
	pub, err := ssh.ParsePublicKey(bind.HostKey)
	if err != nil {
		return nil, fmt.Errorf("ssh agent: parse host key: %w", err)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(bind.Signature, &sig); err != nil {
		return nil, fmt.Errorf("ssh agent: decode host key signature: %w", err)
	}
	if err := pub.Verify(bind.SessionID, &sig); err != nil {
		return nil, fmt.Errorf("ssh agent: verify %s signature: %w", sessionBindExtension, err)
	}
	fp := ssh.FingerprintSHA256(pub)
	a.mu.Lock()
	a.boundHostKey = fp
	a.boundHostKeyType = pub.Type()
	a.mu.Unlock()
	return nil, nil
}

func (s *Supervisor) hasSSHKeys() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m != nil && s.m.Wall != nil && len(s.m.Wall.SSHKeys) > 0
}

func (s *Supervisor) sshKeySet() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil || s.m.Wall == nil || len(s.m.Wall.SSHKeys) == 0 {
		return nil
	}
	out := make(map[string]bool, len(s.m.Wall.SSHKeys))
	for _, k := range s.m.Wall.SSHKeys {
		out[k] = true
	}
	return out
}

func (s *Supervisor) closeSSHAgent() {
	if s.sshAgent != nil {
		s.sshAgent.Close()
	}
}

// serveAgentStream serves one guest-opened link.KindAgent stream using
// x/crypto/ssh/agent.ServeAgent. When no ssh_keys are configured for the
// session, the stream is refused immediately (spec 7.9).
func (s *Supervisor) serveAgentStream(ctx context.Context, st *link.Stream) {
	defer func() { _ = st.Close() }()
	if !s.hasSSHKeys() || s.sshAgent == nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = st.Close() })
	defer stop()

	connAgent := &sessionSSHAgent{
		store:     s.sshAgent,
		audit:     s.audit,
		sessionID: s.id,
	}
	_ = agent.ServeAgent(connAgent, st)
}
