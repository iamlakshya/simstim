package alerts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	maxAlertsFileBytes = 1 << 20
	maxTokenFileBytes  = 16 << 10
	configLockWait     = 5 * time.Second
)

// readBoundedRegular opens path without blocking on special files, validates
// that the opened descriptor is a regular file (and private when requirePrivate
// is true), and reads at most maxBytes bytes from that same descriptor.
func readBoundedRegular(path string, maxBytes int64, requirePrivate bool) ([]byte, error) {
	f, err := openNonBlock(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if requirePrivate {
		if err := checkPrivateInfo(path, st); err != nil {
			return nil, err
		}
	} else if !st.Mode().IsRegular() {
		return nil, &Error{Msg: path + " is not a regular file, so it is not used", Hint: "Use a regular file."}
	}
	if st.Size() > maxBytes {
		return nil, &Error{Msg: fmt.Sprintf("%s is larger than %d bytes", path, maxBytes), Hint: "Keep the file within the size limit."}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, &Error{Msg: fmt.Sprintf("%s is larger than %d bytes", path, maxBytes), Hint: "Keep the file within the size limit."}
	}
	return data, nil
}

func readConfig(path string, requirePrivate bool) (api.AlertsConfig, bool, error) {
	data, err := readBoundedRegular(path, maxAlertsFileBytes, requirePrivate)
	if errors.Is(err, fs.ErrNotExist) {
		return api.AlertsConfig{}, false, nil
	}
	if err != nil {
		var ae *Error
		if errors.As(err, &ae) {
			return api.AlertsConfig{}, true, err
		}
		return api.AlertsConfig{}, true, fmt.Errorf("read %s: %w", path, err)
	}
	c, err := Parse(data)
	return c, true, err
}

// Read returns the config in the file at path, and whether the file exists.
func Read(path string) (api.AlertsConfig, bool, error) {
	return readConfig(path, false)
}

// Load reads, checks and fills in the file at path. A missing file means
// alerts are off: it returns nil and no error.
func Load(path string) (*Settings, error) {
	data, err := readBoundedRegular(path, maxAlertsFileBytes, true)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		var ae *Error
		if errors.As(err, &ae) {
			return nil, err
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	c, err := Parse(data)
	if err != nil {
		return nil, err
	}
	s, err := Check(c)
	if err != nil {
		return nil, err
	}
	return s, checkTokenFiles(s)
}

func checkTokenFiles(s *Settings) error {
	for _, d := range s.Destinations {
		if d.TokenFile == "" {
			continue
		}
		if _, err := readToken(d.TokenFile); err != nil {
			return err
		}
	}
	return nil
}

// ReadToken reads a destination token file, which must be a private regular
// file within maxTokenFileBytes.
func ReadToken(path string) (string, error) {
	return readToken(path)
}

// readToken reads a token file, which must be a private regular file within
// maxTokenFileBytes.
func readToken(path string) (string, error) {
	expanded, err := expandHomeChecked(path)
	if err != nil {
		return "", err
	}
	path = expanded
	b, err := readBoundedRegular(path, maxTokenFileBytes, true)
	if err != nil {
		var ae *Error
		if errors.As(err, &ae) {
			return "", err
		}
		return "", &Error{Msg: "cannot read the token file: " + err.Error(), Hint: "Check that " + path + " exists."}
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" || strings.ContainsAny(tok, "\r\n\x00") {
		return "", &Error{Msg: "the token file " + path + " is empty or has more than one line", Hint: "Put only the token in it."}
	}
	return tok, nil
}

func configLockPath(path string) string { return path + ".lock" }

func encodeConfig(c api.AlertsConfig) ([]byte, error) {
	s, err := Check(c)
	if err != nil {
		return nil, err
	}
	if err := checkTokenFiles(s); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# Alerts for %s sessions on this host: which events to send, and where.\n", brand.DisplayName)
	fmt.Fprintf(&buf, "# Written by `%s host alerts set`. You may edit it by hand; keep it mode 0600.\n\n", brand.Name)
	if err := toml.NewEncoder(&buf).Encode(c); err != nil {
		return nil, fmt.Errorf("encode alerts.toml: %w", err)
	}
	return buf.Bytes(), nil
}

// Save checks c and writes it to path, mode 0600, under an exclusive lock so
// concurrent writers cannot clobber one another and a reader always sees the
// old file or the new one and never half of one.
func Save(path string, c api.AlertsConfig) error {
	data, err := encodeConfig(c)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("make %s: %w", dir, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), configLockWait)
	defer cancel()
	return withLock(ctx, configLockPath(path), func(*os.File) error {
		return writeFile(path, data)
	})
}

// Update serialises a read-modify-write update to path under an exclusive lock.
// fn receives the current config (when exists is true) and any read/parse error,
// and returns the replacement config to validate and publish atomically.
func Update(path string, fn func(current api.AlertsConfig, exists bool, readErr error) (api.AlertsConfig, error)) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("make %s: %w", dir, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), configLockWait)
	defer cancel()
	return withLock(ctx, configLockPath(path), func(*os.File) error {
		old, exists, readErr := readConfig(path, true)
		next, err := fn(old, exists, readErr)
		if err != nil {
			return err
		}
		data, err := encodeConfig(next)
		if err != nil {
			return err
		}
		return writeFile(path, data)
	})
}

func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("make %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".alerts-*")
	if err != nil {
		return fmt.Errorf("write alerts.toml: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("write alerts.toml: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write alerts.toml: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("write alerts.toml: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write alerts.toml: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("write alerts.toml: %w", err)
	}
	return nil
}
