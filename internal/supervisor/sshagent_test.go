package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
)

func genEd25519KeyPair(t *testing.T) (ed25519.PrivateKey, ssh.PublicKey, []byte) {
	t.Helper()
	pubRaw, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	pub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		t.Fatalf("ssh public key: %v", err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "deploy")
	if err != nil {
		t.Fatalf("marshal ed25519: %v", err)
	}
	return priv, pub, pem.EncodeToMemory(blk)
}

func genRSAKeyPair(t *testing.T) (ssh.PublicKey, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa: %v", err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ssh rsa public key: %v", err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "rsa-deploy")
	if err != nil {
		t.Fatalf("marshal rsa: %v", err)
	}
	return pub, pem.EncodeToMemory(blk)
}

func readAuditEntries(t *testing.T, path string) []AuditEntry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit log %s: %v", path, err)
	}
	var out []AuditEntry
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("parse audit line %q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

func TestSSHAgentConcurrentSignArmAndClose(t *testing.T) {
	_, edPub1, edPEM1 := genEd25519KeyPair(t)
	_, edPub2, edPEM2 := genEd25519KeyPair(t)
	rsaPub1, rsaPEM1 := genRSAKeyPair(t)
	rsaPub2, rsaPEM2 := genRSAKeyPair(t)

	store := newSSHAgentStore()
	if _, err := store.Arm("DEPLOY_ED", edPEM1); err != nil {
		t.Fatalf("Arm(DEPLOY_ED): %v", err)
	}
	if _, err := store.Arm("DEPLOY_RSA", rsaPEM1); err != nil {
		t.Fatalf("Arm(DEPLOY_RSA): %v", err)
	}

	payload := []byte("concurrent-sign-payload")
	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Concurrent signers using both ed25519 and RSA keys across Arm replacement and Close.
	for _, pair := range []struct {
		pub   ssh.PublicKey
		flags agent.SignatureFlags
	}{
		{edPub1, 0},
		{edPub2, 0},
		{rsaPub1, agent.SignatureFlagRsaSha256},
		{rsaPub2, agent.SignatureFlagRsaSha512},
	} {
		wg.Add(1)
		go func(pub ssh.PublicKey, flags agent.SignatureFlags) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _, sig, err := store.sign(pub, payload, flags)
				if err != nil {
					continue
				}
				if verr := pub.Verify(payload, sig); verr != nil {
					t.Errorf("signature failed verify during concurrent Arm/Close: %v", verr)
					return
				}
			}
		}(pair.pub, pair.flags)
	}

	// Repeatedly replace keys in place under Arm (which zeroes the old private key).
	for i := range 25 {
		if i%2 == 0 {
			if _, err := store.Arm("DEPLOY_ED", edPEM2); err != nil {
				t.Fatalf("Arm replace ed2: %v", err)
			}
			if _, err := store.Arm("DEPLOY_RSA", rsaPEM2); err != nil {
				t.Fatalf("Arm replace rsa2: %v", err)
			}
		} else {
			if _, err := store.Arm("DEPLOY_ED", edPEM1); err != nil {
				t.Fatalf("Arm replace ed1: %v", err)
			}
			if _, err := store.Arm("DEPLOY_RSA", rsaPEM1); err != nil {
				t.Fatalf("Arm replace rsa1: %v", err)
			}
		}
	}

	// Close zeroes every key while signers are still active.
	store.Close()
	close(stop)
	wg.Wait()

	if got := store.list(); len(got) != 0 {
		t.Fatalf("list after Close = %d keys, want 0", len(got))
	}
}

func TestSSHAgentProtocolAndAudit(t *testing.T) {
	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "audit.jsonl")
	aud, err := openAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()

	_, edPub, edPEM := genEd25519KeyPair(t)
	rsaPub, rsaPEM := genRSAKeyPair(t)

	store := newSSHAgentStore()
	defer store.Close()

	edFP, err := store.Arm("DEPLOY_KEY", edPEM)
	if err != nil {
		t.Fatalf("Arm(DEPLOY_KEY): %v", err)
	}
	if edFP != ssh.FingerprintSHA256(edPub) {
		t.Fatalf("fingerprint = %q, want %q", edFP, ssh.FingerprintSHA256(edPub))
	}
	rsaFP, err := store.Arm("RSA_KEY", rsaPEM)
	if err != nil {
		t.Fatalf("Arm(RSA_KEY): %v", err)
	}
	if rsaFP != ssh.FingerprintSHA256(rsaPub) {
		t.Fatalf("rsa fingerprint = %q, want %q", rsaFP, ssh.FingerprintSHA256(rsaPub))
	}

	c1, c2 := net.Pipe()
	deadline := time.Now().Add(10 * time.Second)
	_ = c1.SetDeadline(deadline)
	_ = c2.SetDeadline(deadline)

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- agent.ServeAgent(&sessionSSHAgent{
			store:     store,
			audit:     aud,
			sessionID: "sess1234",
		}, c2)
		_ = c2.Close()
	}()

	cli := agent.NewClient(c1)

	// 1. List returns only the armed keys with their secret names as comments.
	listed, err := cli.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(listed) != 2 || listed[0].Comment != "DEPLOY_KEY" || listed[1].Comment != "RSA_KEY" {
		t.Fatalf("listed = %+v, want [DEPLOY_KEY RSA_KEY]", listed)
	}

	// 2. Sign (ed25519) & SignWithFlags (RSA SHA-256 / SHA-512) produce valid signatures.
	payload := []byte("session-payload-1")
	sig, err := cli.Sign(edPub, payload)
	if err != nil {
		t.Fatalf("Sign(ed25519): %v", err)
	}
	if err := edPub.Verify(payload, sig); err != nil {
		t.Fatalf("ed25519 signature failed verify: %v", err)
	}
	rsaSig, err := cli.SignWithFlags(rsaPub, payload, agent.SignatureFlagRsaSha256)
	if err != nil {
		t.Fatalf("SignWithFlags(rsa-sha2-256): %v", err)
	}
	if rsaSig.Format != ssh.KeyAlgoRSASHA256 {
		t.Fatalf("rsa sig format = %q, want %q", rsaSig.Format, ssh.KeyAlgoRSASHA256)
	}
	if err := rsaPub.Verify(payload, rsaSig); err != nil {
		t.Fatalf("rsa-sha2-256 signature failed verify: %v", err)
	}

	// 3. Every mutating operation and unknown extension is refused.
	extraPriv, _, _ := genEd25519KeyPair(t)
	if err := cli.Add(agent.AddedKey{PrivateKey: extraPriv, Comment: "evil"}); err == nil {
		t.Error("Add unexpectedly succeeded")
	}
	if err := cli.Remove(edPub); err == nil {
		t.Error("Remove unexpectedly succeeded")
	}
	if err := cli.RemoveAll(); err == nil {
		t.Error("RemoveAll unexpectedly succeeded")
	}
	if err := cli.Lock([]byte("pw")); err == nil {
		t.Error("Lock unexpectedly succeeded")
	}
	if err := cli.Unlock([]byte("pw")); err == nil {
		t.Error("Unlock unexpectedly succeeded")
	}
	if _, err := cli.Extension("unknown@openssh.com", []byte("x")); err == nil {
		t.Error("unknown extension unexpectedly succeeded")
	}

	// 4. Forged session-bind@openssh.com (bad signature) is refused.
	hostPriv, hostPub, _ := genEd25519KeyPair(t)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	sessID := []byte("0123456789abcdef0123456789abcdef")
	badSig, err := hostSigner.Sign(rand.Reader, []byte("wrong-session-id"))
	if err != nil {
		t.Fatal(err)
	}
	badBind := ssh.Marshal(struct {
		HostKey      []byte
		SessionID    []byte
		Signature    []byte
		IsForwarding bool
	}{
		HostKey:      hostPub.Marshal(),
		SessionID:    sessID,
		Signature:    ssh.Marshal(badSig),
		IsForwarding: false,
	})
	if _, err := cli.Extension(sessionBindExtension, badBind); err == nil {
		t.Error("forged session-bind@openssh.com unexpectedly succeeded")
	}

	// 5. Valid session-bind@openssh.com succeeds and attaches host_key to subsequent audit lines.
	goodSig, err := hostSigner.Sign(rand.Reader, sessID)
	if err != nil {
		t.Fatal(err)
	}
	goodBind := ssh.Marshal(struct {
		HostKey      []byte
		SessionID    []byte
		Signature    []byte
		IsForwarding bool
	}{
		HostKey:      hostPub.Marshal(),
		SessionID:    sessID,
		Signature:    ssh.Marshal(goodSig),
		IsForwarding: false,
	})
	if _, err := cli.Extension(sessionBindExtension, goodBind); err != nil {
		t.Fatalf("valid session-bind@openssh.com failed: %v", err)
	}
	if _, err := cli.Sign(edPub, []byte("after-bind")); err != nil {
		t.Fatalf("Sign after session-bind failed: %v", err)
	}

	_ = c1.Close()
	<-srvDone

	// 6. Verify audit log recorded ssh_sign with fingerprint and bound host_key.
	entries := readAuditEntries(t, auditPath)
	var signDetails []sshSignAudit
	for _, e := range entries {
		if e.Event != "ssh_sign" {
			continue
		}
		var d sshSignAudit
		if err := json.Unmarshal([]byte(e.Detail), &d); err != nil {
			t.Fatalf("unmarshal ssh_sign detail %q: %v", e.Detail, err)
		}
		signDetails = append(signDetails, d)
	}
	if len(signDetails) != 3 {
		t.Fatalf("got %d ssh_sign audit entries, want 3: %+v", len(signDetails), signDetails)
	}
	if signDetails[0].Key != "DEPLOY_KEY" || signDetails[0].Fingerprint != edFP || signDetails[0].HostKey != "" {
		t.Errorf("signDetails[0] = %+v, want DEPLOY_KEY %s without host_key", signDetails[0], edFP)
	}
	if signDetails[1].Key != "RSA_KEY" || signDetails[1].Fingerprint != rsaFP || signDetails[1].Algorithm != ssh.KeyAlgoRSASHA256 {
		t.Errorf("signDetails[1] = %+v, want RSA_KEY %s %s", signDetails[1], rsaFP, ssh.KeyAlgoRSASHA256)
	}
	wantHostFP := ssh.FingerprintSHA256(hostPub)
	if signDetails[2].Key != "DEPLOY_KEY" || signDetails[2].HostKey != wantHostFP || signDetails[2].HostKeyType != hostPub.Type() {
		t.Errorf("signDetails[2] = %+v, want bound host_key=%s type=%s", signDetails[2], wantHostFP, hostPub.Type())
	}

	// 7. Close zeroes in-memory private key bytes and clears the list.
	store.mu.RLock()
	rawEd, ok := store.keys[0].rawKey.(*ed25519.PrivateKey)
	store.mu.RUnlock()
	if !ok || rawEd == nil {
		t.Fatalf("expected *ed25519.PrivateKey in store, got %T", store.keys[0].rawKey)
	}
	keySlice := *rawEd
	store.Close()
	for i, b := range keySlice {
		if b != 0 {
			t.Fatalf("private key byte %d not zeroed after Close()", i)
		}
	}
	if got := store.list(); len(got) != 0 {
		t.Fatalf("store.list() after Close = %d, want 0", len(got))
	}
}

func TestSupervisorRefusesAgentStreamWithoutSSHKeys(t *testing.T) {
	c1, c2 := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	_ = c1.SetDeadline(deadline)
	_ = c2.SetDeadline(deadline)

	supSess := link.New(c1, link.Supervisor, link.Options{})
	guestSess := link.New(c2, link.Guest, link.Options{})
	defer func() {
		_ = supSess.Close()
		_ = guestSess.Close()
	}()

	s := &Supervisor{
		id: "nokeys01",
		m:  &host.Manifest{ID: "nokeys01", Wall: &host.WallRecord{Driver: "process"}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		st, err := supSess.Accept(ctx)
		if err != nil {
			return
		}
		s.serveAgentStream(ctx, st)
	}()

	st, err := guestSess.Open(ctx, link.KindAgent, struct{}{})
	if err != nil {
		t.Fatalf("guest Open(KindAgent): %v", err)
	}
	defer st.Close()
	cli := agent.NewClient(st)
	if _, err := cli.List(); err == nil {
		t.Fatal("agent List succeeded when session had no ssh_keys")
	}
}
