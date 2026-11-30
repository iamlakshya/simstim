package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/supply"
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

func signEnvelope(t *testing.T, signer ssh.Signer, namespace string, env supply.LaunchEnvelope) (meta, sigPEM []byte) {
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
		Namespace:      supply.LaunchNamespace(),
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
		Namespace:      supply.LaunchNamespace(),
	}
	before := dirSnapshot(t, dir)

	newBin := []byte("\x7fELF-new-launcher-0.6.0-payload")
	goodEnv := supply.LaunchEnvelope{
		Role:    supply.LaunchRole,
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
	env := supply.LaunchEnvelope{Role: supply.LaunchRole, Version: "0.6.1", Arch: "amd64", SHA256: shaHex(newBin)}
	meta, _ := json.Marshal(env)
	meta = append(meta, '\n')
	if err := os.WriteFile(metaPath, meta, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-Y", "sign", "-n", supply.LaunchNamespace(), "-f", keyPath, metaPath).CombinedOutput(); err != nil {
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
		Namespace:      supply.LaunchNamespace(),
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
