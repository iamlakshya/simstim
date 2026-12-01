package supply

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/brand"
)

// LaunchRole is the fixed role string carried inside every signed launcher
// envelope (isolation spec 14.9.2, 21.9).
const LaunchRole = "launch"

// LaunchNamespace returns the dedicated SSHSIG namespace used to sign
// launch-<arch>.json envelopes (isolation spec 14.9.2, 21.9).
func LaunchNamespace() string { return brand.Name + "-launch" }

// LaunchInstallDir returns the fixed root-owned directory where the optional
// slot launcher is installed on Linux hosts (isolation spec 14.4.6).
func LaunchInstallDir() string { return "/usr/local/libexec/" + brand.Name }

// LaunchInstallPath returns the fixed root-owned path of the optional slot
// launcher binary (isolation spec 14.4.6).
func LaunchInstallPath() string { return LaunchInstallDir() + "/launch" }

// LaunchAssetName returns the release binary filename for arch.
func LaunchAssetName(arch string) string {
	return fmt.Sprintf("%s-linux-%s", brand.LaunchBinary, arch)
}

// LaunchEnvelopeAssetName returns the signed envelope filename for arch.
func LaunchEnvelopeAssetName(arch string) string {
	return fmt.Sprintf("launch-%s.json", arch)
}

// LaunchEnvelopeSigAssetName returns the SSHSIG signature filename for arch.
func LaunchEnvelopeSigAssetName(arch string) string {
	return fmt.Sprintf("launch-%s.json.sig", arch)
}

// LaunchEnvelope is the signed release metadata for one architecture's slot
// launcher binary (isolation spec 14.9.2, 21.9).
type LaunchEnvelope struct {
	Role    string `json:"role"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
	SHA256  string `json:"sha256"`
}

// ValidateLaunchEnvelope checks every field of e against isolation spec 14.9.2
// and 21.9.
func ValidateLaunchEnvelope(e LaunchEnvelope) error {
	if e.Role != LaunchRole {
		return fmt.Errorf("supply: launcher envelope role %q is not %q. Try: regenerate the launcher envelope with cmd/supply launch-envelope", e.Role, LaunchRole)
	}
	if e.Arch != "amd64" && e.Arch != "arm64" {
		return fmt.Errorf("supply: unsupported launcher envelope arch %q. Try: use amd64 or arm64", e.Arch)
	}
	if _, err := ParseSemver(e.Version); err != nil {
		return err
	}
	if !IsLowerSHA256Hex(e.SHA256) {
		return fmt.Errorf("supply: launcher envelope sha256 %q must be 64 lower-case hex characters. Try: regenerate the launcher envelope with cmd/supply launch-envelope", e.SHA256)
	}
	return nil
}

// DecodeLaunchEnvelope strictly decodes and validates a signed launch-<arch>.json
// envelope, refusing unknown fields, duplicate keys and trailing tokens.
func DecodeLaunchEnvelope(raw []byte) (LaunchEnvelope, error) {
	if len(raw) == 0 {
		return LaunchEnvelope{}, errors.New("supply: launcher envelope is empty. Try: regenerate the launcher envelope with cmd/supply launch-envelope")
	}
	if err := RejectDuplicateJSONObjectKeys(raw); err != nil {
		return LaunchEnvelope{}, fmt.Errorf("supply: launcher envelope: %w. Try: pass a valid launch-<arch>.json object with unique lowercase keys", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var env LaunchEnvelope
	if err := dec.Decode(&env); err != nil {
		return LaunchEnvelope{}, fmt.Errorf("supply: decode launcher envelope: %w. Try: regenerate the launcher envelope with cmd/supply launch-envelope", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return LaunchEnvelope{}, errors.New("supply: launcher envelope contains trailing data. Try: pass a single launch-<arch>.json JSON object")
	}
	if err := ValidateLaunchEnvelope(env); err != nil {
		return LaunchEnvelope{}, err
	}
	return env, nil
}

// BuildLaunchEnvelope computes the SHA-256 of binaryPath and encodes the
// canonical LaunchEnvelope JSON for version and arch.
func BuildLaunchEnvelope(binaryPath, ver, arch string) (LaunchEnvelope, []byte, error) {
	sum, size, err := FileDigest(binaryPath)
	if err != nil {
		return LaunchEnvelope{}, nil, fmt.Errorf("%w. Try: check that the launcher binary exists and is readable", err)
	}
	if size <= 0 {
		return LaunchEnvelope{}, nil, fmt.Errorf("supply: launcher binary %s is empty. Try: rebuild ./cmd/launch before generating the envelope", binaryPath)
	}
	env := LaunchEnvelope{
		Role:    LaunchRole,
		Version: strings.TrimPrefix(strings.TrimSpace(ver), "v"),
		Arch:    strings.TrimSpace(arch),
		SHA256:  strings.ToLower(sum),
	}
	if err := ValidateLaunchEnvelope(env); err != nil {
		return LaunchEnvelope{}, nil, err
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return LaunchEnvelope{}, nil, fmt.Errorf("supply: encode launcher envelope: %w. Try: check the launcher envelope fields", err)
	}
	raw = append(raw, '\n')
	return env, raw, nil
}

// ParseReleaseSigners extracts the trusted SSH public keys from an
// allowed-signers text block such as .github/release-signers or
// helpers.ReleaseSigners.
//
// The shared allowed-signers file carries namespaces="file" for checksums.txt
// verification by install.sh and ssh-keygen; ParseReleaseSigners intentionally
// skips that namespaces= option here because VerifyLaunchEnvelopeSignature
// binds verification directly to its explicit namespace parameter
// (<brand>-launch) via sshsig.Signature.Namespace and sshsig.Verify, ensuring
// a "file" signature can never validate as a launcher envelope.
func ParseReleaseSigners(signersText string) ([]ssh.PublicKey, error) {
	var keys []ssh.PublicKey
	for _, line := range strings.Split(signersText, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "release" {
			return nil, fmt.Errorf("supply: malformed release signer line %q. Try: use \"release <key-type> <base64-key>\" in allowed-signers", line)
		}
		idx := 1
		if strings.HasPrefix(fields[idx], "namespaces=") {
			idx++
		}
		if idx+1 >= len(fields) {
			return nil, fmt.Errorf("supply: release signer line missing public key: %q. Try: check the allowed-signers file format", line)
		}
		keyLine := strings.Join(fields[idx:], " ")
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyLine))
		if err != nil {
			return nil, fmt.Errorf("supply: parse release signer key: %w. Try: check the SSH public key in allowed-signers", err)
		}
		keys = append(keys, pub)
	}
	if len(keys) == 0 {
		return nil, errors.New("supply: no release signer keys configured. Try: pass an allowed-signers file with at least one release key")
	}
	return keys, nil
}

// VerifyLaunchEnvelopeSignature verifies sigPEM over meta in Go using
// github.com/hiddeco/sshsig against the trusted keys in signersText and the
// required namespace (isolation spec 14.9.2, question 38). It never executes
// ssh-keygen.
func VerifyLaunchEnvelopeSignature(meta, sigPEM []byte, signersText, namespace string) error {
	if len(meta) == 0 {
		return errors.New("supply: empty launcher envelope. Try: pass a non-empty launch-<arch>.json file")
	}
	if len(sigPEM) == 0 {
		return errors.New("supply: empty launcher signature. Try: sign launch-<arch>.json with ssh-keygen -Y sign or re-download launch-<arch>.json.sig")
	}
	if strings.TrimSpace(namespace) == "" {
		return fmt.Errorf("supply: empty signature namespace. Try: pass the launcher namespace (%s)", LaunchNamespace())
	}
	keys, err := ParseReleaseSigners(signersText)
	if err != nil {
		return err
	}
	sig, err := sshsig.Unarmor(sigPEM)
	if err != nil {
		return fmt.Errorf("supply: decode launcher sshsig: %w. Try: pass an ASCII-armored SSH signature file (.sig)", err)
	}
	if sig.Namespace != namespace {
		return fmt.Errorf("supply: launcher signature namespace %q does not match %q. Try: sign the envelope with ssh-keygen -Y sign -n %s", sig.Namespace, namespace, namespace)
	}
	if sig.HashAlgorithm != sshsig.HashSHA512 && sig.HashAlgorithm != sshsig.HashSHA256 {
		return fmt.Errorf("supply: unsupported launcher signature hash %q. Try: sign the envelope with sha512 or sha256", sig.HashAlgorithm)
	}
	for _, pub := range keys {
		if err := sshsig.Verify(bytes.NewReader(meta), sig, pub, sig.HashAlgorithm, namespace); err == nil {
			return nil
		}
	}
	return errors.New("supply: launcher envelope signature did not match any trusted release key. Try: re-download the release files or check the allowed-signers file")
}

func buildLaunchItem(release, arch, assetDir, baseURL string, require bool) (Item, bool, error) {
	assetName := LaunchAssetName(arch)
	binPath := filepath.Join(assetDir, assetName)
	if _, err := os.Stat(binPath); err != nil {
		if require {
			return Item{}, false, fmt.Errorf("supply: missing launcher binary %s: %w. Try: build ./cmd/launch for linux/%s first", binPath, err, arch)
		}
		return Item{}, false, nil
	}
	sum, size, err := FileDigest(binPath)
	if err != nil {
		return Item{}, false, err
	}
	ver := strings.TrimPrefix(strings.TrimSpace(release), "v")
	if _, err := ParseSemver(ver); err != nil {
		return Item{}, false, fmt.Errorf("supply: launcher release version %q: %w", release, err)
	}
	envPath := filepath.Join(assetDir, LaunchEnvelopeAssetName(arch))
	if rawEnv, err := os.ReadFile(filepath.Clean(envPath)); err == nil {
		env, derr := DecodeLaunchEnvelope(rawEnv)
		if derr != nil {
			return Item{}, false, derr
		}
		if env.Arch != arch || env.Version != ver || env.SHA256 != strings.ToLower(sum) {
			return Item{}, false, fmt.Errorf("supply: %s does not match %s (%s %s). Try: regenerate %s", envPath, assetName, ver, arch, LaunchEnvelopeAssetName(arch))
		}
	} else if require {
		return Item{}, false, fmt.Errorf("supply: missing launcher envelope %s: %w. Try: run cmd/supply launch-envelope first", envPath, err)
	}
	fsv, _, err := FileFSVerityDigest(binPath)
	if err != nil {
		return Item{}, false, err
	}
	return Item{
		Kind:     LaunchRole,
		Name:     brand.LaunchBinary,
		Version:  ver,
		Arch:     arch,
		Asset:    assetName,
		SHA256:   strings.ToLower(sum),
		FSVerity: fsv,
		Size:     size,
		URL:      baseURL + "/" + assetName,
		Licence:  "Apache-2.0",
	}, true, nil
}
