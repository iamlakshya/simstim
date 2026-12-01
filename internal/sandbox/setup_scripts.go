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
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// MaxSetupScriptBytes caps the size of any repository hook script read for
// trust hashing or verification so a large or growing file cannot stall a
// session start.
const MaxSetupScriptBytes int64 = 1 << 20 // 1 MiB

// InspectedScripts holds the verified hex SHA-256 digests and canonical v2
// setup hash for the executable repository hooks under one top-level folder.
type InspectedScripts struct {
	Hash   string
	Setup  string
	Resume string
	Stop   string
}

// SetupScriptError describes why a repository's setup scripts could not be
// inspected: either a symlink leaving the repository (Outside) or an
// unreadable/oversized script or top-level folder (Err).
type SetupScriptError struct {
	Script  string // relative path ".<brand>/<kind>", or "" when Top could not be opened
	Top     string // repository top level when Script == ""
	Outside bool
	Err     error
}

func (e *SetupScriptError) Error() string {
	switch {
	case e.Outside:
		return e.Script + " points outside the repository"
	case e.Script == "":
		return "could not read the folder " + e.Top + ": " + unwrapPathErr(e.Err).Error()
	default:
		return "could not read " + e.Script + ": " + unwrapPathErr(e.Err).Error()
	}
}

func (e *SetupScriptError) Unwrap() error { return e.Err }

// SetupScriptRel returns the relative path ".<name>/<kind>" inside a repository.
func SetupScriptRel(kind string) string {
	return filepath.Join("."+brand.Name, kind)
}

// ComputeSetupHashV2 computes the canonical v2 setup hash across the three
// repository hook scripts (spec 19.2). Missing scripts pass "" and hash as "none".
func ComputeSetupHashV2(setupHex, resumeHex, stopHex string) string {
	norm := func(s string) string {
		if s == "" {
			return "none"
		}
		return s
	}
	payload := fmt.Sprintf("v2\nsetup %s\nresume %s\nstop %s\n", norm(setupHex), norm(resumeHex), norm(stopHex))
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// InspectScripts inspects .<name>/setup, resume and stop under top inside an
// os.Root boundary using the rules of spec 19.2 and a bounded read limit.
// Both host and client inspection paths delegate here so trust hashing and
// error classification stay identical.
func InspectScripts(top string) (InspectedScripts, *SetupScriptError) {
	root, err := os.OpenRoot(top)
	if err != nil {
		return InspectedScripts{}, &SetupScriptError{Top: top, Err: err}
	}
	defer root.Close()

	var sums [3]string
	kinds := [3]string{"setup", "resume", "stop"}
	for i, kind := range kinds {
		rel := SetupScriptRel(kind)
		full := filepath.Join(top, rel)
		sum, serr := inspectScriptInRoot(root, rel, full)
		if serr != nil {
			return InspectedScripts{}, serr
		}
		sums[i] = sum
	}
	return InspectedScripts{
		Hash:   ComputeSetupHashV2(sums[0], sums[1], sums[2]),
		Setup:  sums[0],
		Resume: sums[1],
		Stop:   sums[2],
	}, nil
}

// InspectSetupScripts inspects .<name>/setup, resume and stop under top inside
// an os.Root boundary using the exact rules of spec 19.2. Returns nil when no
// executable scripts and no errors are present. Escaping symlinks and
// unreadable scripts are returned lazily on RepoSetupScripts so --no-setup-script
// and remembered refusals still win before failing the start.
func InspectSetupScripts(repo, top string) *api.RepoSetupScripts {
	res, serr := InspectScripts(top)
	if serr != nil {
		switch {
		case serr.Outside:
			return &api.RepoSetupScripts{
				Repo:         repo,
				ErrorCode:    api.CodeSetupOutside,
				ErrorScript:  serr.Script,
				ErrorMessage: fmt.Sprintf("the setup script of %s, %s, points outside the repository, so it cannot run", repo, serr.Script),
			}
		case serr.Script == "":
			return &api.RepoSetupScripts{
				Repo:         repo,
				ErrorCode:    api.CodeSetupUnreadable,
				ErrorMessage: fmt.Sprintf("could not read the folder %s, so the setup scripts of %s cannot be checked: %v", top, repo, unwrapPathErr(serr.Err)),
			}
		default:
			return &api.RepoSetupScripts{
				Repo:         repo,
				ErrorCode:    api.CodeSetupUnreadable,
				ErrorScript:  serr.Script,
				ErrorMessage: fmt.Sprintf("could not read the setup script of %s, %s: %v", repo, serr.Script, unwrapPathErr(serr.Err)),
			}
		}
	}
	if res.Setup == "" && res.Resume == "" && res.Stop == "" {
		return nil
	}
	return &api.RepoSetupScripts{
		Repo:         repo,
		Hash:         res.Hash,
		HasSetup:     res.Setup != "",
		HasResume:    res.Resume != "",
		HasStop:      res.Stop != "",
		SetupSHA256:  res.Setup,
		ResumeSHA256: res.Resume,
	}
}

// VerifyScriptSHA256 checks that rel inside rootDir is an executable regular
// file (confined to rootDir via os.OpenRoot) within MaxSetupScriptBytes whose
// SHA-256 matches wantHex.
func VerifyScriptSHA256(rootDir, rel, wantHex string) error {
	if strings.TrimSpace(wantHex) == "" {
		return errors.New("the session kept no script digest to check it against")
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return fmt.Errorf("could not open workspace root %s: %w", rootDir, unwrapPathErr(err))
	}
	defer root.Close()

	st, err := root.Stat(rel)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("the script is missing")
	case err != nil:
		return fmt.Errorf("could not check %s: %w", rel, unwrapPathErr(err))
	case !st.Mode().IsRegular() || st.Mode()&0o111 == 0:
		return errors.New("the script is not an executable regular file")
	}
	f, err := openRepoFile(root, rel)
	if err != nil {
		return fmt.Errorf("could not read %s: %w", rel, unwrapPathErr(err))
	}
	defer f.Close()
	st, err = f.Stat()
	if err != nil {
		return fmt.Errorf("could not stat %s: %w", rel, unwrapPathErr(err))
	}
	if !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
		return errors.New("the script is no longer an executable regular file")
	}
	got, err := hashBoundedScript(f, st.Size())
	if err != nil {
		return fmt.Errorf("could not hash %s: %w", rel, unwrapPathErr(err))
	}
	if !strings.EqualFold(got, strings.TrimSpace(wantHex)) {
		return errors.New("it changed after the start")
	}
	return nil
}

func inspectScriptInRoot(root *os.Root, rel, full string) (string, *SetupScriptError) {
	st, err := root.Stat(rel)
	switch {
	case err != nil:
		if isExecRegularPath(full) {
			return "", &SetupScriptError{Script: rel, Outside: true}
		}
		return "", nil
	case !st.Mode().IsRegular() || st.Mode()&0o111 == 0:
		return "", nil
	}
	f, err := openRepoFile(root, rel)
	if err != nil {
		return "", &SetupScriptError{Script: rel, Err: err}
	}
	defer f.Close()
	st, err = f.Stat()
	switch {
	case err != nil:
		return "", &SetupScriptError{Script: rel, Err: err}
	case !st.Mode().IsRegular() || st.Mode()&0o111 == 0:
		return "", nil
	}
	sum, err := hashBoundedScript(f, st.Size())
	if err != nil {
		return "", &SetupScriptError{Script: rel, Err: err}
	}
	return sum, nil
}

func hashBoundedScript(f *os.File, size int64) (string, error) {
	if size > MaxSetupScriptBytes {
		return "", fmt.Errorf("exceeds the %d byte setup script limit", MaxSetupScriptBytes)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxSetupScriptBytes+1))
	if err != nil {
		return "", fmt.Errorf("read setup script: %w", err)
	}
	if n > MaxSetupScriptBytes {
		return "", fmt.Errorf("exceeds the %d byte setup script limit", MaxSetupScriptBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isExecRegularPath(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
}

func unwrapPathErr(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
