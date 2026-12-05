package host

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

const maxSandboxFileBytes = sandbox.MaxRepoFileBytes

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
	parsed, issues := sandbox.ParseRepoFileBytes(rel, raw)
	if len(issues) > 0 {
		return nil, sandboxFileErr(issues[0].Message, issues[0].Hint)
	}
	return &repoSandboxFile{
		Wall:    parsed.Wall,
		Preset:  parsed.Preset,
		Unknown: parsed.Unknown,
		LAN:     parsed.LAN,
		Allow:   parsed.Allow,
		Deny:    parsed.Deny,
	}, nil
}
