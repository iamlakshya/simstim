package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/supply"
)

// handleUpdate replaces cfg.TargetPath with a strictly newer release binary
// verified by an SSHSIG-signed launch-<arch>.json envelope in Go (isolation
// spec 14.4.6, 14.9.2, 21.9). It never executes the candidate binary before
// replacement and leaves the target untouched on any refusal or I/O error.
func handleUpdate(cfg Config, r *bufio.Reader, req updateRequest) response {
	meta := make([]byte, req.MetaSize)
	if _, err := io.ReadFull(r, meta); err != nil {
		return errResp("read launcher envelope: " + err.Error())
	}
	sig := make([]byte, req.SigSize)
	if _, err := io.ReadFull(r, sig); err != nil {
		return errResp("read launcher signature: " + err.Error())
	}

	if err := supply.VerifyLaunchEnvelopeSignature(meta, sig, cfg.Signers, cfg.Namespace); err != nil {
		return errResp("envelope signature verification failed: " + err.Error())
	}

	env, err := supply.DecodeLaunchEnvelope(meta)
	if err != nil {
		return errResp("invalid launcher envelope: " + err.Error())
	}
	if env.Role != supply.LaunchRole {
		return errResp("envelope role must be launch")
	}
	if env.Arch != cfg.Arch {
		return errResp(fmt.Sprintf("envelope arch %q does not match host arch %q", env.Arch, cfg.Arch))
	}
	curVer := strings.TrimPrefix(strings.TrimSpace(cfg.CurrentVersion), "v")
	cmp, err := supply.CompareSemver(env.Version, curVer)
	if err != nil {
		return errResp("cannot compare version: " + err.Error())
	}
	if cmp <= 0 {
		return errResp(fmt.Sprintf("candidate version %s is not newer than current version %s", env.Version, curVer))
	}

	if err := installVerifiedBinary(cfg.TargetPath, r, req.Size, env.SHA256); err != nil {
		return errResp(err.Error())
	}
	return response{
		OK:      true,
		Version: env.Version,
		SHA256:  env.SHA256,
	}
}

func installVerifiedBinary(targetPath string, r io.Reader, wantSize int64, wantSHA256 string) error {
	cleanTarget := filepath.Clean(targetPath)
	dir := filepath.Dir(cleanTarget)
	base := filepath.Base(cleanTarget)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return errors.New("invalid launcher target path")
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open launcher directory: %w", err)
	}
	defer root.Close()

	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return fmt.Errorf("generate temp filename: %w", err)
	}
	tmpName := ".launch-update-" + hex.EncodeToString(randBuf[:])
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create staged launcher binary: %w", err)
	}
	installed := false
	defer func() {
		if !installed {
			_ = f.Close()
			_ = root.Remove(tmpName)
		}
	}()

	h := sha256.New()
	n, err := io.CopyN(io.MultiWriter(f, h), r, wantSize)
	if err != nil {
		return fmt.Errorf("read candidate binary (%d of %d bytes): %w", n, wantSize, err)
	}
	// Reject any unexpected trailing bytes after the declared binary size.
	var extra [1]byte
	if en, rerr := r.Read(extra[:]); en > 0 || (rerr != nil && !errors.Is(rerr, io.EOF)) {
		if en > 0 {
			return errors.New("unexpected trailing bytes after candidate binary")
		}
		return fmt.Errorf("check end of input: %w", rerr)
	}

	gotSHA := hex.EncodeToString(h.Sum(nil))
	if gotSHA != wantSHA256 {
		return fmt.Errorf("binary sha256 %s does not match signed envelope %s", gotSHA, wantSHA256)
	}

	if err := f.Chmod(0o755); err != nil {
		return fmt.Errorf("chmod staged binary: %w", err)
	}
	if os.Geteuid() == 0 {
		if err := f.Chown(0, 0); err != nil {
			return fmt.Errorf("chown staged binary: %w", err)
		}
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync staged binary: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close staged binary: %w", err)
	}
	if err := root.Rename(tmpName, base); err != nil {
		return fmt.Errorf("replace launcher binary: %w", err)
	}
	installed = true
	if df, derr := root.Open("."); derr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}
