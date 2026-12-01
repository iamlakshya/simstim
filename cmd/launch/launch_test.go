package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/supply/launch"
)

func makeTestKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	auth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	return signer, `release namespaces="file" ` + auth
}

func signEnvelope(t *testing.T, signer ssh.Signer, namespace string, env launch.Envelope) (meta, sigPEM []byte) {
	t.Helper()
	var err error
	meta, err = json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	meta = append(meta, '\n')
	sig, err := sshsig.Sign(bytes.NewReader(meta), signer, sshsig.HashSHA512, namespace)
	if err != nil {
		t.Fatal(err)
	}
	return meta, sshsig.Armor(sig)
}

func makeUpdateStream(meta, sigPEM, binary []byte) []byte {
	hdr, _ := json.Marshal(updateRequest{
		Op:       opUpdate,
		MetaSize: int64(len(meta)),
		SigSize:  int64(len(sigPEM)),
		Size:     int64(len(binary)),
	})
	var buf bytes.Buffer
	buf.Write(hdr)
	buf.WriteByte('\n')
	buf.Write(meta)
	buf.Write(sigPEM)
	buf.Write(binary)
	return buf.Bytes()
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func dirSnapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = shaHex(b)
	}
	return out
}

func assertSnapshotEqual(t *testing.T, label string, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s changed directory entries: before=%v after=%v", label, before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("%s modified %s: before=%s after=%s", label, k, v, after[k])
		}
	}
}

func TestRefusesArgumentsAndInvalidRequestsWithoutChange(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "launch")
	origBytes := []byte("\x7fELF-old-launcher-0.5.0")
	if err := os.WriteFile(target, origBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	_, signers := makeTestKey(t)
	cfg := Config{
		CurrentVersion: "0.5.0",
		Arch:           "amd64",
		TargetPath:     target,
		Signers:        signers,
		Namespace:      launch.Namespace(),
		CallerUID:      1000,
		CallerGID:      1000,
	}
	before := dirSnapshot(t, dir)

	// Any CLI argument is refused immediately.
	var out bytes.Buffer
	if code := runMain(cfg, []string{"--version"}, bytes.NewReader(nil), &out); code != 1 {
		t.Fatalf("args exit code = %d, want 1", code)
	}
	var resp response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.OK || resp.Error == "" {
		t.Fatalf("args response = %q", out.String())
	}
	assertSnapshotEqual(t, "args", before, dirSnapshot(t, dir))

	validSHA := strings.Repeat("a", 64)
	validStart := fmt.Sprintf(`{"op":"start","session":"abcd2345","driver":"chv","vmm":%q,"kernel":%q,"tools":%q,"image":%q,"agents":%q,"tools_root_hash":%q,"tools_data_blocks":10,"image_root_hash":%q,"image_data_blocks":20,"cpus":2,"memory_mib":1024,"disk_max_gib":10}`,
		validSHA, validSHA, validSHA, validSHA, validSHA, validSHA, validSHA)

	badInputs := []struct {
		name string
		raw  []byte
	}{
		{"empty", []byte("\n")},
		{"over-64KiB", append([]byte(`{"op":"slots","pad":"`+strings.Repeat("x", maxRequestBytes)+`"}`), '\n')},
		{"nul-byte", []byte("{\"op\":\"slots\"\x00}\n")},
		{"unknown-op", []byte(`{"op":"exec","cmd":"id"}` + "\n")},
		{"unknown-field", []byte(`{"op":"slots","extra":1}` + "\n")},
		{"cross-op-field", []byte(`{"op":"kill","session":"abcd2345","size":10}` + "\n")},
		{"duplicate-field", []byte(`{"op":"kill","op":"kill","session":"abcd2345"}` + "\n")},
		{"mixed-case-duplicate-op", []byte(`{"op":"update","Op":"kill","meta_size":10,"Meta_Size":20,"sig_size":10,"size":10}` + "\n")},
		{"mixed-case-duplicate-session", []byte(`{"op":"kill","session":"../etc/passwd","Session":"abcd2345"}` + "\n")},
		{"uppercase-key-only", []byte(`{"Op":"slots"}` + "\n")},
		{"unicode-fold-long-s-key", []byte("{\"op\":\"kill\",\"\u017fession\":\"abcd2345\"}\n")},
		{"unicode-fold-kelvin-key", []byte("{\"op\":\"prune\",\"\u212aeep\":[\"" + validSHA + "\"]}\n")},
		{"trailing-json", []byte(`{"op":"slots"} {"op":"slots"}` + "\n")},
		{"bad-session-uppercase", []byte(`{"op":"kill","session":"ABCD2345"}` + "\n")},
		{"bad-session-traversal", []byte(`{"op":"kill","session":"../etc"}` + "\n")},
		{"bad-session-digits", []byte(`{"op":"kill","session":"abcd0189"}` + "\n")},
		{"bad-digest-uppercase", []byte(`{"op":"store","sha256":"` + strings.Repeat("A", 64) + `","size":10}` + "\n")},
		{"bad-digest-short", []byte(`{"op":"store","sha256":"` + strings.Repeat("a", 63) + `","size":10}` + "\n")},
		{"bad-digest-nonhex", []byte(`{"op":"store","sha256":"` + strings.Repeat("g", 64) + `","size":10}` + "\n")},
		{"bad-store-size", []byte(`{"op":"store","sha256":"` + validSHA + `","size":0}` + "\n")},
		{"bad-driver", []byte(strings.Replace(validStart, `"chv"`, `"qemu"`, 1) + "\n")},
		{"bad-cpus", []byte(strings.Replace(validStart, `"cpus":2`, `"cpus":0`, 1) + "\n")},
		{"bad-memory", []byte(strings.Replace(validStart, `"memory_mib":1024`, `"memory_mib":64`, 1) + "\n")},
		{"bad-memory-below-api-min", []byte(strings.Replace(validStart, `"memory_mib":1024`, `"memory_mib":128`, 1) + "\n")},
		{"bad-copy-same", []byte(`{"op":"copy","from":"abcd2345","to":"abcd2345"}` + "\n")},
		{"bad-copy-path", []byte(`{"op":"copy","from":"abcd2345/checkpoints/../../etc","to":"efgh2345"}` + "\n")},
		{"bad-copy-time", []byte(`{"op":"copy","from":"abcd2345/checkpoints/not-a-time","to":"efgh2345"}` + "\n")},
		{"bad-prune-digest", []byte(`{"op":"prune","keep":["deadbeef"]}` + "\n")},
		{"bad-update-zero", []byte(`{"op":"update","meta_size":0,"sig_size":10,"size":10}` + "\n")},
		{"bad-update-huge-meta", []byte(fmt.Sprintf(`{"op":"update","meta_size":%d,"sig_size":10,"size":10}`+"\n", maxMetaBytes+1))},
	}

	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			code := runMain(cfg, nil, bytes.NewReader(tc.raw), &buf)
			if code != 1 {
				t.Fatalf("code = %d, want 1 (out=%q)", code, buf.String())
			}
			var r response
			if err := json.Unmarshal(buf.Bytes(), &r); err != nil || r.OK || r.Error == "" {
				t.Fatalf("bad response = %q (%v)", buf.String(), err)
			}
			assertSnapshotEqual(t, tc.name, before, dirSnapshot(t, dir))
		})
	}

	// Valid non-update ops parse cleanly and return a clean refusal without touching disk in H17.
	validNonUpdate := []string{
		validStart,
		`{"op":"store","sha256":"` + validSHA + `","size":4096}`,
		`{"op":"kill","session":"abcd2345"}`,
		`{"op":"destroy","session":"abcd2345"}`,
		`{"op":"copy","from":"abcd2345","to":"efgh2345"}`,
		`{"op":"copy","from":"abcd2345/checkpoints/20261129T120000.000Z","to":"efgh2345"}`,
		`{"op":"prune","keep":["` + validSHA + `"]}`,
		`{"op":"slots"}`,
	}
	for _, raw := range validNonUpdate {
		if _, err := parseRequest([]byte(raw)); err != nil {
			t.Errorf("parseRequest(%s) failed unexpectedly: %v", raw, err)
		}
		var buf bytes.Buffer
		if code := runMain(cfg, nil, strings.NewReader(raw+"\n"), &buf); code != 1 {
			t.Errorf("H17 non-update op %s exit = %d, want 1", raw, code)
		}
		assertSnapshotEqual(t, raw, before, dirSnapshot(t, dir))
	}
}

func TestUpdateVerificationAndRefusalPaths(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "launch")
	origBytes := []byte("\x7fELF-old-launcher-0.5.0")
	if err := os.WriteFile(target, origBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	signer, signers := makeTestKey(t)
	otherSigner, _ := makeTestKey(t)
	cfg := Config{
		CurrentVersion: "0.5.0",
		Arch:           "amd64",
		TargetPath:     target,
		Signers:        signers,
		Namespace:      launch.Namespace(),
		CallerUID:      1000,
		CallerGID:      1000,
	}
	before := dirSnapshot(t, dir)

	newBin := []byte("\x7fELF-new-launcher-0.6.0-payload")
	goodEnv := launch.Envelope{
		Role:    launch.Role,
		Version: "0.6.0",
		Arch:    "amd64",
		SHA256:  shaHex(newBin),
	}

	refusalCases := []struct {
		name   string
		stream []byte
		want   string
	}{
		{
			name: "wrong-signing-key",
			stream: func() []byte {
				m, s := signEnvelope(t, otherSigner, cfg.Namespace, goodEnv)
				return makeUpdateStream(m, s, newBin)
			}(),
			want: "signature",
		},
		{
			name: "wrong-namespace-file",
			stream: func() []byte {
				m, s := signEnvelope(t, signer, "file", goodEnv)
				return makeUpdateStream(m, s, newBin)
			}(),
			want: "namespace",
		},
		{
			name: "wrong-role",
			stream: func() []byte {
				e := goodEnv
				e.Role = "helper"
				m, s := signEnvelope(t, signer, cfg.Namespace, e)
				return makeUpdateStream(m, s, newBin)
			}(),
			want: "role",
		},
		{
			name: "wrong-arch",
			stream: func() []byte {
				e := goodEnv
				e.Arch = "arm64"
				m, s := signEnvelope(t, signer, cfg.Namespace, e)
				return makeUpdateStream(m, s, newBin)
			}(),
			want: "arch",
		},
		{
			name: "same-version",
			stream: func() []byte {
				e := goodEnv
				e.Version = "0.5.0"
				m, s := signEnvelope(t, signer, cfg.Namespace, e)
				return makeUpdateStream(m, s, newBin)
			}(),
			want: "not newer",
		},
		{
			name: "older-version",
			stream: func() []byte {
				e := goodEnv
				e.Version = "0.4.9"
				m, s := signEnvelope(t, signer, cfg.Namespace, e)
				return makeUpdateStream(m, s, newBin)
			}(),
			want: "not newer",
		},
		{
			name: "prerelease-not-newer-than-stable",
			stream: func() []byte {
				e := goodEnv
				e.Version = "0.5.0-rc.1"
				m, s := signEnvelope(t, signer, cfg.Namespace, e)
				return makeUpdateStream(m, s, newBin)
			}(),
			want: "not newer",
		},
		{
			name: "binary-sha256-mismatch",
			stream: func() []byte {
				m, s := signEnvelope(t, signer, cfg.Namespace, goodEnv)
				tampered := append([]byte(nil), newBin...)
				tampered[len(tampered)-1] ^= 0xff
				return makeUpdateStream(m, s, tampered)
			}(),
			want: "sha256",
		},
		{
			name: "truncated-binary",
			stream: func() []byte {
				m, s := signEnvelope(t, signer, cfg.Namespace, goodEnv)
				hdr, _ := json.Marshal(updateRequest{
					Op: opUpdate, MetaSize: int64(len(m)), SigSize: int64(len(s)), Size: int64(len(newBin)),
				})
				var b bytes.Buffer
				b.Write(hdr)
				b.WriteByte('\n')
				b.Write(m)
				b.Write(s)
				b.Write(newBin[:len(newBin)-3])
				return b.Bytes()
			}(),
			want: "read candidate binary",
		},
		{
			name: "trailing-extra-bytes",
			stream: func() []byte {
				m, s := signEnvelope(t, signer, cfg.Namespace, goodEnv)
				return append(makeUpdateStream(m, s, newBin), '!')
			}(),
			want: "trailing",
		},
	}

	for _, tc := range refusalCases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			code := runMain(cfg, nil, bytes.NewReader(tc.stream), &out)
			if code != 1 {
				t.Fatalf("exit = %d, want 1 (out=%q)", code, out.String())
			}
			var r response
			if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.OK || !strings.Contains(strings.ToLower(r.Error), tc.want) {
				t.Fatalf("response = %q, want error containing %q", out.String(), tc.want)
			}
			assertSnapshotEqual(t, tc.name, before, dirSnapshot(t, dir))
		})
	}

	// Valid signed newer update succeeds and atomically replaces the target binary.
	meta, sigPEM := signEnvelope(t, signer, cfg.Namespace, goodEnv)
	var out bytes.Buffer
	if code := runMain(cfg, nil, bytes.NewReader(makeUpdateStream(meta, sigPEM, newBin)), &out); code != 0 {
		t.Fatalf("valid update failed (code=%d): %s", code, out.String())
	}
	var okResp response
	if err := json.Unmarshal(out.Bytes(), &okResp); err != nil || !okResp.OK || okResp.Version != "0.6.0" || okResp.SHA256 != goodEnv.SHA256 {
		t.Fatalf("valid update response = %q", out.String())
	}
	gotBytes, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(gotBytes, newBin) {
		t.Fatalf("target binary after update = %q (%v), want %q", gotBytes, err, newBin)
	}
	st, err := os.Stat(target)
	if err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("target perm = %v (%v), want 0755", st, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "launch" {
		t.Fatalf("leftover files after update: %v (%v)", entries, err)
	}
}

func TestUpdateInteroperatesWithOpenSSHKeygenSign(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "rel")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pubRaw, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(pubRaw))
	signers := `release namespaces="file" ` + f[0] + " " + f[1]

	installDir := filepath.Join(dir, "libexec")
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(installDir, "launch")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}

	newBin := []byte("\x7fELF-signed-by-openssh-0.6.1")
	metaPath := filepath.Join(dir, "launch-amd64.json")
	env := launch.Envelope{Role: launch.Role, Version: "0.6.1", Arch: "amd64", SHA256: shaHex(newBin)}
	meta, _ := json.Marshal(env)
	meta = append(meta, '\n')
	if err := os.WriteFile(metaPath, meta, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-Y", "sign", "-n", launch.Namespace(), "-f", keyPath, metaPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v\n%s", err, out)
	}
	sigPEM, err := os.ReadFile(metaPath + ".sig")
	if err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		CurrentVersion: "0.6.0",
		Arch:           "amd64",
		TargetPath:     target,
		Signers:        signers,
		Namespace:      launch.Namespace(),
		CallerUID:      1000,
		CallerGID:      1000,
	}
	var out bytes.Buffer
	if code := runMain(cfg, nil, bytes.NewReader(makeUpdateStream(meta, sigPEM, newBin)), &out); code != 0 {
		t.Fatalf("openssh-signed update failed (code=%d): %s", code, out.String())
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, newBin) {
		t.Fatalf("updated binary mismatch: %q (%v)", got, err)
	}
}

type gatedUpdateReader struct {
	head     []byte
	tail     []byte
	headOff  int
	tailOff  int
	atTail   chan struct{}
	release  chan struct{}
	signaled bool
	relOnce  sync.Once
}

func newGatedUpdateReader(head, tail []byte) *gatedUpdateReader {
	return &gatedUpdateReader{
		head:    head,
		tail:    tail,
		atTail:  make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (g *gatedUpdateReader) Release() {
	g.relOnce.Do(func() { close(g.release) })
}

func (g *gatedUpdateReader) Read(p []byte) (int, error) {
	if g.headOff < len(g.head) {
		n := copy(p, g.head[g.headOff:])
		g.headOff += n
		return n, nil
	}
	if !g.signaled {
		g.signaled = true
		close(g.atTail)
	}
	<-g.release
	if g.tailOff < len(g.tail) {
		n := copy(p, g.tail[g.tailOff:])
		g.tailOff += n
		return n, nil
	}
	return 0, io.EOF
}

func TestUpdateRefusesMissingCallerAndConcurrentDowngrade(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "launch")
	origBytes := []byte("\x7fELF-old-launcher-0.5.0")
	if err := os.WriteFile(target, origBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	signer, signers := makeTestKey(t)

	bin06 := []byte("\x7fELF-launcher-0.6.0")
	env06 := launch.Envelope{Role: launch.Role, Version: "0.6.0", Arch: "amd64", SHA256: shaHex(bin06)}
	meta06, sig06 := signEnvelope(t, signer, launch.Namespace(), env06)

	bin07 := []byte("\x7fELF-launcher-0.7.0")
	env07 := launch.Envelope{Role: launch.Role, Version: "0.7.0", Arch: "amd64", SHA256: shaHex(bin07)}
	meta07, sig07 := signEnvelope(t, signer, launch.Namespace(), env07)

	// 1. Missing SUDO_UID and CallerUID == 0 must be refused.
	t.Setenv("SUDO_UID", "")
	t.Setenv("SUDO_GID", "")
	unauthCfg := Config{
		CurrentVersion: "0.5.0",
		Arch:           "amd64",
		TargetPath:     target,
		Signers:        signers,
		Namespace:      launch.Namespace(),
	}
	var unauthOut bytes.Buffer
	if code := runMain(unauthCfg, nil, bytes.NewReader(makeUpdateStream(meta06, sig06, bin06)), &unauthOut); code != 1 {
		t.Fatalf("unauthenticated update exit = %d, want 1 (%s)", code, unauthOut.String())
	}
	var unauthResp response
	if err := json.Unmarshal(unauthOut.Bytes(), &unauthResp); err != nil || unauthResp.Code != "launcher_refused" {
		t.Fatalf("unauthenticated update resp = %q, want launcher_refused", unauthOut.String())
	}

	// 2. Two concurrent updates started while 0.5.0 is on disk (0.7.0 and 0.6.0):
	// both snapshot 0.5.0's inode before 0.7.0 installs, so 0.6.0 must refuse
	// rather than rolling 0.7.0 back to 0.6.0.
	cfg := Config{
		CurrentVersion: "0.5.0",
		Arch:           "amd64",
		TargetPath:     target,
		Signers:        signers,
		Namespace:      launch.Namespace(),
		CallerUID:      1000,
		CallerGID:      1000,
	}
	hdr06, err := json.Marshal(updateRequest{
		Op: opUpdate, MetaSize: int64(len(meta06)), SigSize: int64(len(sig06)), Size: int64(len(bin06)),
	})
	if err != nil {
		t.Fatal(err)
	}
	stream06Head := append(append(append(hdr06, '\n'), meta06...), sig06...)

	gate := newGatedUpdateReader(stream06Head, bin06)
	var resp06 response
	done06 := make(chan struct{})
	go func() {
		defer close(done06)
		var out06 bytes.Buffer
		_ = runMain(cfg, nil, gate, &out06)
		_ = json.Unmarshal(bytes.TrimSpace(out06.Bytes()), &resp06)
	}()
	defer func() {
		gate.Release()
		<-done06
	}()

	// Wait until handleUpdate has snapshotted 0.5.0's inode, consumed header +
	// meta + sig from bufio.Reader, verified the signature, and asked the reader
	// for the first byte of bin06.
	select {
	case <-gate.atTail:
	case <-done06:
		t.Fatalf("0.6.0 update exited before payload read: %+v", resp06)
	}

	// Now install 0.7.0 to completion (replaces target with a new inode).
	var out07 bytes.Buffer
	if code := runMain(cfg, nil, bytes.NewReader(makeUpdateStream(meta07, sig07, bin07)), &out07); code != 0 {
		t.Fatalf("0.7.0 update failed: %s", out07.String())
	}

	// Release 0.6.0's binary payload; under the directory flock it must see
	// the changed inode and refuse instead of downgrading.
	gate.Release()
	<-done06
	if resp06.OK || !strings.Contains(resp06.Error, "changed concurrently") {
		t.Fatalf("stale concurrent 0.6.0 update = %+v, want refusal mentioning changed concurrently", resp06)
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, bin07) {
		t.Fatalf("target binary after concurrent update = %q (%v), want 0.7.0", got, err)
	}

	// 3. Running from an older binary whose SelfPath inode differs from TargetPath
	// must also refuse sequentially.
	oldCopy := filepath.Join(t.TempDir(), "old-launch-0.5.0")
	if err := os.WriteFile(oldCopy, origBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	staleSelfCfg := cfg
	staleSelfCfg.SelfPath = oldCopy
	var outSelf bytes.Buffer
	if code := runMain(staleSelfCfg, nil, bytes.NewReader(makeUpdateStream(meta06, sig06, bin06)), &outSelf); code != 1 {
		t.Fatalf("stale SelfPath update exit = %d, want 1 (%s)", code, outSelf.String())
	}
	var respSelf response
	if err := json.Unmarshal(bytes.TrimSpace(outSelf.Bytes()), &respSelf); err != nil || respSelf.OK || !strings.Contains(respSelf.Error, "no longer matches running binary") {
		t.Fatalf("stale SelfPath update resp = %q", outSelf.String())
	}
}

func TestUpdateSelfPathFailClosed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "launch")
	origBytes := []byte("\x7fELF-old-launcher-0.5.0")
	if err := os.WriteFile(target, origBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	signer, signers := makeTestKey(t)

	bin06 := []byte("\x7fELF-launcher-0.6.0")
	env06 := launch.Envelope{Role: launch.Role, Version: "0.6.0", Arch: "amd64", SHA256: shaHex(bin06)}
	meta06, sig06 := signEnvelope(t, signer, launch.Namespace(), env06)

	t.Run("unreadable-self-path", func(t *testing.T) {
		cfg := Config{
			CurrentVersion: "0.5.0",
			Arch:           "amd64",
			TargetPath:     target,
			SelfPath:       filepath.Join(t.TempDir(), "missing-self"),
			Signers:        signers,
			Namespace:      launch.Namespace(),
			CallerUID:      1000,
			CallerGID:      1000,
		}
		var out bytes.Buffer
		if code := runMain(cfg, nil, bytes.NewReader(makeUpdateStream(meta06, sig06, bin06)), &out); code != 1 {
			t.Fatalf("missing SelfPath update exit = %d, want 1 (%s)", code, out.String())
		}
		var resp response
		if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil || resp.OK || !strings.Contains(resp.Error, "cannot verify running launcher binary identity") {
			t.Fatalf("missing SelfPath update resp = %q", out.String())
		}
		got, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(got, origBytes) {
			t.Fatalf("target modified after missing SelfPath refusal: %q (%v)", got, err)
		}
	})

	t.Run("missing-target-with-self-path", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("requires Unix file identity")
		}
		missingDir := t.TempDir()
		missingTarget := filepath.Join(missingDir, "launch")
		selfCopy := filepath.Join(t.TempDir(), "running-launch-0.5.0")
		if err := os.WriteFile(selfCopy, origBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := Config{
			CurrentVersion: "0.5.0",
			Arch:           "amd64",
			TargetPath:     missingTarget,
			SelfPath:       selfCopy,
			Signers:        signers,
			Namespace:      launch.Namespace(),
			CallerUID:      1000,
			CallerGID:      1000,
		}
		var out bytes.Buffer
		if code := runMain(cfg, nil, bytes.NewReader(makeUpdateStream(meta06, sig06, bin06)), &out); code != 1 {
			t.Fatalf("missing target with SelfPath exit = %d, want 1 (%s)", code, out.String())
		}
		var resp response
		if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil || resp.OK || !strings.Contains(resp.Error, "no longer matches running binary") {
			t.Fatalf("missing target with SelfPath resp = %q", out.String())
		}
		if _, err := os.Stat(missingTarget); !os.IsNotExist(err) {
			t.Fatalf("missing target created despite SelfPath mismatch: err=%v", err)
		}
	})
}

func TestHelperLaunchSelfExeLateSnapshot(t *testing.T) {
	target := os.Getenv("LAUNCH_TEST_LATE_TARGET")
	if target == "" {
		t.Skip("subprocess helper")
	}
	cfg := defaultConfig()
	cfg.CurrentVersion = "0.5.0"
	cfg.Arch = "amd64"
	cfg.TargetPath = target
	cfg.Signers = os.Getenv("LAUNCH_TEST_SIGNERS")
	cfg.Namespace = launch.Namespace()
	cfg.CallerUID = 1000
	cfg.CallerGID = 1000

	if _, err := os.Stdout.WriteString("READY\n"); err != nil {
		os.Exit(2)
	}
	_ = runMain(cfg, nil, os.Stdin, os.Stdout)
	os.Exit(0)
}

func TestUpdateRefusesLateSnapshotViaProcSelfExe(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux /proc/self/exe")
	}
	if got := defaultConfig().SelfPath; got != "/proc/self/exe" {
		t.Fatalf("defaultConfig().SelfPath = %q, want /proc/self/exe", got)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "launch")
	copyExecutableFile(t, exe, target)

	signer, signers := makeTestKey(t)
	bin06 := []byte("\x7fELF-launcher-0.6.0")
	env06 := launch.Envelope{Role: launch.Role, Version: "0.6.0", Arch: "amd64", SHA256: shaHex(bin06)}
	meta06, sig06 := signEnvelope(t, signer, launch.Namespace(), env06)

	bin07 := []byte("\x7fELF-launcher-0.7.0")
	replacement := filepath.Join(dir, "launch-0.7.0")
	if err := os.WriteFile(replacement, bin07, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, target, "-test.run=^TestHelperLaunchSelfExeLateSnapshot$")
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = append(os.Environ(),
		"LAUNCH_TEST_LATE_TARGET="+target,
		"LAUNCH_TEST_SIGNERS="+signers,
	)
	inW, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		_ = inW.Close()
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()

	br := bufio.NewReader(outR)
	readyLine, err := br.ReadString('\n')
	if err != nil || readyLine != "READY\n" {
		t.Fatalf("helper readiness = %q (%v), stderr=%s", readyLine, err, stderr.String())
	}

	// Atomically replace target with 0.7.0 BEFORE sending the 0.6.0 request,
	// so the already-running 0.5.0 process snapshots initialTarget late (seeing
	// 0.7.0's inode) while /proc/self/exe still points to the unlinked 0.5.0 inode.
	if err := os.Rename(replacement, target); err != nil {
		t.Fatal(err)
	}

	if _, err := inW.Write(makeUpdateStream(meta06, sig06, bin06)); err != nil {
		t.Fatal(err)
	}
	if err := inW.Close(); err != nil {
		t.Fatal(err)
	}

	respLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read helper response: %v (stderr=%s)", err, stderr.String())
	}
	waited = true
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper wait: %v (stderr=%s)", err, stderr.String())
	}
	var resp response
	if err := json.Unmarshal(bytes.TrimSpace([]byte(respLine)), &resp); err != nil {
		t.Fatalf("decode helper response %q: %v", respLine, err)
	}
	if resp.OK || !strings.Contains(resp.Error, "no longer matches running binary") {
		t.Fatalf("late-snapshot /proc/self/exe update = %+v, want refusal mentioning no longer matches running binary", resp)
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, bin07) {
		t.Fatalf("target binary after late-snapshot update = %q (%v), want 0.7.0", got, err)
	}
}

func copyExecutableFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}
