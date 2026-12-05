package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/brand"
)

// Limits on config files (docs/contributing/cli-spec.md 13.1).
const (
	MaxConfigBytes      = 1 << 20 // 1 MiB per file
	MaxConfigKeyParts   = 64      // parts in one dotted key
	MaxConfigValueDepth = 64      // nested arrays and inline tables
	MaxConfigKeyBytes   = 8 << 20 // total bytes across all full key names
)

// ConfigReadError describes a config file that could not be opened, is not a
// regular file, or exceeds a structural size limit.
type ConfigReadError struct {
	Path       string
	Code       string // "unreadable" or "too_large"
	Msg        string
	Line       int
	Column     int
	NonRegular bool
	Mode       fs.FileMode
	Err        error
}

func (e *ConfigReadError) Error() string {
	if e.Msg != "" {
		return e.Msg
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return "cannot read " + e.Path
}

func (e *ConfigReadError) Unwrap() error { return e.Err }

// SettingsPath returns the path of config.toml.
func SettingsPath() string { return DefaultStore().SettingsPath() }

// HostsPath returns the path of hosts.toml.
func HostsPath() string { return DefaultStore().HostsPath() }

// AbbrevPath replaces the user's home folder prefix with "~/" using forward
// slashes on every platform (docs/contributing/cli-spec.md 13.5).
func AbbrevPath(path string) string { return DefaultStore().AbbrevPath(path) }

// FormatByteSize formats a byte count for people, such as "8.1 MiB",
// "12.0 KiB" or "512 bytes".
func FormatByteSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}

// readBoundedRegular opens path once without blocking on FIFOs, checks that it
// is a regular file, and reads at most maxBytes of it. It returns a typed
// *ConfigReadError whose Code is "not_exist", "too_large", or "unreadable".
func readBoundedRegular(path string, maxBytes int64) ([]byte, *ConfigReadError) {
	f, err := openConfigNoBlock(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, &ConfigReadError{Path: path, Code: "not_exist", Err: err}
	}
	if err != nil {
		return nil, &ConfigReadError{Path: path, Code: "unreadable", Msg: err.Error(), Err: err}
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, &ConfigReadError{Path: path, Code: "unreadable", Msg: err.Error(), Err: err}
	}
	if !fi.Mode().IsRegular() {
		return nil, &ConfigReadError{
			Path:       path,
			Code:       "unreadable",
			Msg:        "is not a regular file",
			NonRegular: true,
			Mode:       fi.Mode(),
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, &ConfigReadError{Path: path, Code: "unreadable", Msg: err.Error(), Err: err}
	}
	if int64(len(b)) > maxBytes {
		return nil, &ConfigReadError{
			Path: path,
			Code: "too_large",
			Msg:  fmt.Sprintf("exceeds %d-byte limit", maxBytes),
		}
	}
	return b, nil
}

// ReadConfigFile opens path once, checks that it is a regular file, and reads
// at most MaxConfigBytes of it. A missing file returns (nil, false, nil).
func ReadConfigFile(path string) (data []byte, exists bool, err error) {
	b, re := readBoundedRegular(path, MaxConfigBytes)
	if re == nil {
		return b, true, nil
	}
	if re.Code == "not_exist" {
		return nil, false, nil
	}
	if re.Code == "too_large" {
		re.Msg = "is larger than 1 MiB"
	}
	return nil, true, re
}

var errFileTooLarge = errors.New("file exceeds size limit")

// readBoundedRegularFile opens path non-blocking, checks that it is a regular
// file, and reads at most maxBytes of it. A missing file returns os.ErrNotExist.
func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	b, re := readBoundedRegular(path, maxBytes)
	if re == nil {
		return b, nil
	}
	switch {
	case re.Code == "not_exist":
		return nil, re.Err
	case re.NonRegular:
		return nil, fmt.Errorf("%s is not a regular file", path)
	case re.Code == "too_large":
		return nil, fmt.Errorf("%s %s: %w", path, re.Msg, errFileTooLarge)
	default:
		return nil, fmt.Errorf("read %s: %w", path, re.Err)
	}
}

// configCheckHint is the standard Try: line for config errors.
func configCheckHint() string { return brand.Name + " config check" }

// EnsureEditableFile ensures path (config.toml or hosts.toml under st) exists
// by creating it with O_CREATE|O_EXCL under the matching exclusive config lock
// so concurrent writers are never truncated.
func (st *Store) EnsureEditableFile(ctx context.Context, path string) error {
	st = st.orDefault()
	var (
		unlock func()
		err    error
	)
	if filepath.Clean(path) == filepath.Clean(st.HostsPath()) {
		unlock, err = st.lockHostsFile(ctx)
	} else {
		unlock, err = lockConfigFileFor(WithStore(ctx, st), "edit the policy")
	}
	if err != nil {
		return err
	}
	defer unlock()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return fmt.Errorf("create %s: %w", path, err)
	}
	if cerr := f.Close(); cerr != nil {
		return fmt.Errorf("create %s: %w", path, cerr)
	}
	return nil
}

// ReadConfigFileUser reads path via ReadConfigFile and converts any
// ConfigReadError into a KindFailed UserError pointing to config check.
func ReadConfigFileUser(path string) (data []byte, exists bool, err error) {
	data, exists, err = ReadConfigFile(path)
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) {
			return nil, exists, readErrToUser(re)
		}
		return nil, exists, err
	}
	return data, exists, nil
}

// readErrToUser turns a ConfigReadError on hosts.toml into a KindFailed
// UserError pointing to config check (cli-spec 13.4).
func readErrToUser(re *ConfigReadError) error {
	if re.Code == "too_large" {
		return &UserError{
			Msg:  fmt.Sprintf("%s: %s", re.Path, re.Msg),
			Hint: configCheckHint(),
			Code: "config_too_large",
			Kind: KindFailed,
		}
	}
	if re.NonRegular {
		return &UserError{
			Msg:  fmt.Sprintf("%s: %s", re.Path, re.Msg),
			Hint: configCheckHint(),
			Code: "config_unreadable",
			Kind: KindFailed,
		}
	}
	return fmt.Errorf("read %s: %w", re.Path, re.Err)
}
