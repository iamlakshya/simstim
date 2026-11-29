package host

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	tomlv2 "github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/wall"
)

const maxSandboxFileBytes = sandbox.MaxRepoFileBytes

type sandboxFileDoc struct {
	Sandbox sandboxFileSandbox `toml:"sandbox"`
	Network sandboxFileNetwork `toml:"network"`
}

type sandboxFileSandbox struct {
	Wall   string `toml:"wall"`
	Preset string `toml:"preset"`
}

type sandboxFileNetwork struct {
	Allow   []string `toml:"allow"`
	Deny    []string `toml:"deny"`
	Unknown string   `toml:"unknown"`
	LAN     *bool    `toml:"lan"`
}

// repoSandboxFile is a parsed and validated .<name>/sandbox.toml read from a
// repository's working tree on the host.
type repoSandboxFile struct {
	Repo    string
	Rel     string
	Path    string
	Hash    string
	Wall    string
	Preset  string
	Unknown string
	LAN     *bool
	Allow   []string
	Deny    []string
}

func repoSandboxRel() string {
	return sandbox.RepoFileRel()
}

func sandboxFileErr(msg, hint string) error {
	return UserError(api.CodeSandboxFileInvalid, msg, hint)
}

func readSandboxFile(repo, top string) (*repoSandboxFile, error) {
	rawFile, err := sandbox.ReadRepoFile(repo, top)
	if err != nil {
		var rfe *sandbox.RepoFileError
		if errors.As(err, &rfe) {
			return nil, sandboxFileErr(rfe.Msg, rfe.Hint)
		}
		return nil, sandboxFileErr(err.Error(), "Make "+repoSandboxRel()+" a readable regular file inside the repository.")
	}
	if rawFile == nil {
		return nil, nil
	}
	rel := repoSandboxRel()
	sf, err := parseSandboxFileBytes(rel, rawFile.Bytes)
	if err != nil {
		return nil, err
	}
	sf.Repo, sf.Rel, sf.Path, sf.Hash = repo, rel, filepath.Join(top, rel), rawFile.SHA256
	return sf, nil
}

func parseProvidedSandboxFile(a NewArgs) (*repoSandboxFile, error) {
	p := a.RepoSandboxFile
	if p == nil {
		return nil, nil
	}
	rel := repoSandboxRel()
	if len(p.Bytes) > maxSandboxFileBytes {
		return nil, sandboxFileErr(rel+" is larger than 1 MiB", "Keep "+rel+" under 1 MiB.")
	}
	sum := sha256.Sum256(p.Bytes)
	gotHash := hex.EncodeToString(sum[:])
	want := strings.TrimSpace(p.SHA256)
	if want == "" || !strings.EqualFold(want, gotHash) {
		return nil, sandboxFileErr(rel+" SHA-256 did not match its bytes", "Start the session again from the repository.")
	}
	sf, err := parseSandboxFileBytes(rel, p.Bytes)
	if err != nil {
		return nil, err
	}
	repo := strings.TrimSpace(p.Repo)
	if repo == "" {
		repo = strings.TrimSpace(a.Repo)
	}
	if repo == "" {
		repo = strings.TrimSpace(a.Name)
	}
	if repo == "" {
		repo = "repository"
	}
	sf.Repo, sf.Rel, sf.Path, sf.Hash = repo, rel, rel, gotHash
	return sf, nil
}

func parseSandboxFileBytes(rel string, raw []byte) (*repoSandboxFile, error) {
	body := bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})

	var rawDoc map[string]any
	if err := tomlv2.Unmarshal(body, &rawDoc); err != nil {
		return nil, sandboxTOMLError(rel, err)
	}
	if err := checkSandboxFileKeys(rel, rawDoc); err != nil {
		return nil, err
	}

	var doc sandboxFileDoc
	dec := tomlv2.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, sandboxTOMLError(rel, err)
	}

	sf := &repoSandboxFile{LAN: doc.Network.LAN}
	if v := strings.TrimSpace(doc.Sandbox.Wall); v != "" {
		lvl, err := wall.ParseLevel(v)
		if err != nil {
			return nil, sandboxFileErr(fmt.Sprintf("%s has invalid sandbox.wall %q", rel, doc.Sandbox.Wall), `Use "process", "gvisor" or "microvm" in sandbox.wall.`)
		}
		sf.Wall = lvl.String()
	}
	if v := strings.TrimSpace(doc.Sandbox.Preset); v != "" {
		p, err := api.ParseSandboxPreset(v)
		if err != nil {
			return nil, sandboxFileErr(fmt.Sprintf("%s has invalid sandbox.preset %q", rel, doc.Sandbox.Preset), `Use "locked", "balanced" or "open" in sandbox.preset.`)
		}
		sf.Preset = p
	}
	if v := strings.TrimSpace(doc.Network.Unknown); v != "" {
		u, err := api.ParseNetworkUnknown(v)
		if err != nil {
			return nil, sandboxFileErr(fmt.Sprintf("%s has invalid network.unknown %q", rel, doc.Network.Unknown), `Use "deny", "ask", "allow" or "classify" in network.unknown.`)
		}
		sf.Unknown = u
	}

	var err error
	if sf.Deny, err = validateSandboxRules(rel, "network.deny", doc.Network.Deny, true); err != nil {
		return nil, err
	}
	if sf.Allow, err = validateSandboxRules(rel, "network.allow", doc.Network.Allow, false); err != nil {
		return nil, err
	}
	return sf, nil
}

func validateSandboxRules(rel, field string, raw []string, isDeny bool) ([]string, error) {
	var out []string
	for _, entry := range raw {
		clean := strings.TrimSpace(entry)
		if err := egress.ValidateRule(clean, isDeny); err != nil {
			return nil, sandboxFileErr(
				fmt.Sprintf("%s has invalid %s rule %q: %s", rel, field, entry, trimTry(err.Error())),
				fmt.Sprintf("Fix %s in %s.", field, rel))
		}
		if !slices.Contains(out, clean) {
			out = append(out, clean)
		}
	}
	return out, nil
}

// checkSandboxFileKeys rejects disallowed tables and keys (including
// [classifier], [lock], host, profile, mount, secret, SSH key settings and
// case-folding aliases) before strict struct decoding (spec 8.5).
func checkSandboxFileKeys(rel string, doc map[string]any) error {
	allowedTop := map[string]map[string]bool{
		"sandbox": {"wall": true, "preset": true},
		"network": {"allow": true, "deny": true, "unknown": true, "lan": true},
	}
	seenTop := map[string]string{}
	for k, v := range doc {
		low := strings.ToLower(k)
		if prev, dup := seenTop[low]; dup {
			return sandboxFileErr(fmt.Sprintf("%s sets both %q and %q", rel, prev, k), "Keep only lowercase [sandbox] and [network] tables in "+rel+".")
		}
		seenTop[low] = k
		allowedSub, ok := allowedTop[low]
		if !ok || k != low {
			return sandboxFileErr(fmt.Sprintf("%s may not contain [%s]", rel, k),
				"Only [sandbox] (wall, preset) and [network] (allow, deny, unknown, lan) are allowed in "+rel+".")
		}
		sub, ok := v.(map[string]any)
		if !ok {
			return sandboxFileErr(fmt.Sprintf("%s: %s must be a table", rel, k), fmt.Sprintf("Write [%s] as a TOML table in %s.", k, rel))
		}
		seenSub := map[string]string{}
		for sk := range sub {
			slow := strings.ToLower(sk)
			if prev, dup := seenSub[slow]; dup {
				return sandboxFileErr(fmt.Sprintf("%s sets both %q and %q in [%s]", rel, prev, sk, k), fmt.Sprintf("Remove the duplicate key in [%s] in %s.", k, rel))
			}
			seenSub[slow] = sk
			if !allowedSub[slow] || sk != slow {
				return sandboxFileErr(fmt.Sprintf("%s may not set %s.%s", rel, k, sk),
					fmt.Sprintf("Remove %s.%s from %s; a repository file only narrows wall, preset, and network rules.", k, sk, rel))
			}
		}
	}
	return nil
}

func sandboxTOMLError(rel string, err error) error {
	var sme *tomlv2.StrictMissingError
	if errors.As(err, &sme) {
		return sandboxFileErr(fmt.Sprintf("%s contains an unsupported setting: %s", rel, strings.TrimSpace(sme.Error())),
			"Only [sandbox] (wall, preset) and [network] (allow, deny, unknown, lan) are allowed in "+rel+".")
	}
	var de *tomlv2.DecodeError
	if errors.As(err, &de) {
		if line, col := de.Position(); line > 0 {
			return sandboxFileErr(fmt.Sprintf("%s has a TOML error at line %d, column %d: %s", rel, line, col, de.Error()), "Fix the TOML syntax in "+rel+".")
		}
	}
	return sandboxFileErr(fmt.Sprintf("%s could not be parsed: %v", rel, err), "Fix the TOML syntax in "+rel+".")
}

func trimTry(s string) string {
	if before, _, ok := strings.Cut(s, ". Try: "); ok {
		return before
	}
	return s
}
