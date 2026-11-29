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

// InspectSetupScripts inspects .<name>/setup, resume and stop under top inside
// an os.Root boundary using the exact rules of spec 19.2. Returns nil when no
// executable scripts and no errors are present. Escaping symlinks and
// unreadable scripts are returned lazily on RepoSetupScripts so --no-setup-script
// and remembered refusals still win before failing the start.
func InspectSetupScripts(repo, top string) *api.RepoSetupScripts {
	root, err := os.OpenRoot(top)
	if err != nil {
		return &api.RepoSetupScripts{
			Repo:         repo,
			ErrorCode:    api.CodeSetupUnreadable,
			ErrorMessage: fmt.Sprintf("could not read the folder %s, so the setup scripts of %s cannot be checked: %v", top, repo, unwrapPathErr(err)),
		}
	}
	defer root.Close()

	var sums [3]string
	kinds := [3]string{"setup", "resume", "stop"}
	for i, kind := range kinds {
		rel := SetupScriptRel(kind)
		full := filepath.Join(top, rel)
		sum, errCode, errMsg := inspectOneScript(root, repo, rel, full)
		if errCode != "" {
			return &api.RepoSetupScripts{
				Repo:         repo,
				ErrorCode:    errCode,
				ErrorScript:  rel,
				ErrorMessage: errMsg,
			}
		}
		sums[i] = sum
	}
	if sums[0] == "" && sums[1] == "" && sums[2] == "" {
		return nil
	}
	return &api.RepoSetupScripts{
		Repo:         repo,
		Hash:         ComputeSetupHashV2(sums[0], sums[1], sums[2]),
		HasSetup:     sums[0] != "",
		HasResume:    sums[1] != "",
		HasStop:      sums[2] != "",
		SetupSHA256:  sums[0],
		ResumeSHA256: sums[1],
	}
}

// VerifyScriptSHA256 checks that rel inside rootDir is an executable regular
// file (confined to rootDir via os.OpenRoot) whose SHA-256 matches wantHex.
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
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("could not hash %s: %w", rel, unwrapPathErr(err))
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, strings.TrimSpace(wantHex)) {
		return errors.New("it changed after the start")
	}
	return nil
}

func inspectOneScript(root *os.Root, repo, rel, full string) (sum, errCode, errMsg string) {
	st, err := root.Stat(rel)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if isExecRegularPath(full) {
			return "", api.CodeSetupOutside, fmt.Sprintf("the setup script of %s, %s, points outside the repository, so it cannot run", repo, rel)
		}
		return "", "", ""
	case err != nil:
		if isExecRegularPath(full) {
			return "", api.CodeSetupOutside, fmt.Sprintf("the setup script of %s, %s, points outside the repository, so it cannot run", repo, rel)
		}
		return "", "", ""
	case !st.Mode().IsRegular() || st.Mode()&0o111 == 0:
		return "", "", ""
	}
	f, err := openRepoFile(root, rel)
	if err != nil {
		return "", api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: %v", repo, rel, unwrapPathErr(err))
	}
	defer f.Close()
	st, err = f.Stat()
	switch {
	case err != nil:
		return "", api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: %v", repo, rel, unwrapPathErr(err))
	case !st.Mode().IsRegular() || st.Mode()&0o111 == 0:
		return "", "", ""
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", api.CodeSetupUnreadable, fmt.Sprintf("could not read the setup script of %s, %s: %v", repo, rel, unwrapPathErr(err))
	}
	return hex.EncodeToString(h.Sum(nil)), "", ""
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
