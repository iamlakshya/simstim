package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// MaxRepoFileBytes caps a repository's .<name>/sandbox.toml (1 MiB, cli-spec 13.1).
const MaxRepoFileBytes = 1 << 20

// RepoFileError reports a refusal when reading a repository's .<name>/sandbox.toml.
type RepoFileError struct {
	Msg  string
	Hint string
}

func (e *RepoFileError) Error() string { return e.Msg }

// RepoFileRel returns the relative path ".<name>/sandbox.toml" inside a repository.
func RepoFileRel() string {
	return filepath.Join("."+brand.Name, "sandbox.toml")
}

// ReadRepoFile safely reads .<name>/sandbox.toml from top using os.OpenRoot,
// refusing symlinks that leave top, non-regular files (such as FIFOs or
// directories) and files larger than MaxRepoFileBytes (1 MiB). Returns (nil, nil)
// when the file does not exist.
func ReadRepoFile(repo, top string) (*api.RepoSandboxFile, error) {
	rel := RepoFileRel()
	full := filepath.Join(top, rel)
	root, err := os.OpenRoot(top)
	if err != nil {
		return nil, &RepoFileError{
			Msg:  fmt.Sprintf("could not read the folder %s to check %s: %v", top, rel, err),
			Hint: fmt.Sprintf("Make %s readable, then try again.", top),
		}
	}
	defer root.Close()

	f, err := openRepoFile(root, rel)
	if err != nil {
		return nil, classifyOpenRepoFileErr(rel, full, err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, &RepoFileError{
			Msg:  fmt.Sprintf("could not stat %s: %v", rel, err),
			Hint: "Check " + rel + " in the repository, then try again.",
		}
	}
	if !st.Mode().IsRegular() {
		return nil, &RepoFileError{
			Msg:  rel + " is not a regular file",
			Hint: "Replace " + rel + " with a regular TOML file.",
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxRepoFileBytes+1))
	if err != nil {
		return nil, &RepoFileError{
			Msg:  fmt.Sprintf("could not read %s: %v", rel, err),
			Hint: "Check " + rel + " in the repository, then try again.",
		}
	}
	if len(raw) > MaxRepoFileBytes {
		return nil, &RepoFileError{
			Msg:  rel + " is larger than 1 MiB",
			Hint: "Keep " + rel + " under 1 MiB.",
		}
	}
	sum := sha256.Sum256(raw)
	return &api.RepoSandboxFile{
		Repo:   repo,
		Bytes:  raw,
		SHA256: hex.EncodeToString(sum[:]),
	}, nil
}

func classifyOpenRepoFileErr(rel, full string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		if st, lerr := os.Lstat(full); lerr == nil && st.Mode()&os.ModeSymlink != 0 {
			return &RepoFileError{
				Msg:  rel + " is a broken or escaping symlink",
				Hint: "Make " + rel + " a regular file inside the repository.",
			}
		}
		return nil
	}
	if _, lerr := os.Lstat(full); lerr == nil {
		return &RepoFileError{
			Msg:  fmt.Sprintf("%s points outside the repository or cannot be read: %v", rel, err),
			Hint: "Make " + rel + " a readable regular file inside the repository.",
		}
	}
	return &RepoFileError{
		Msg:  fmt.Sprintf("could not read %s: %v", rel, err),
		Hint: "Make " + rel + " a readable regular file inside the repository.",
	}
}
