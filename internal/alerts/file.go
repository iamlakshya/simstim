package alerts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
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

// Read returns the config in the file at path, and whether the file exists.
func Read(path string) (api.AlertsConfig, bool, error) {
	data, err := readBoundedRegular(path, maxAlertsFileBytes, false)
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

// readToken reads a token file, which must be a private regular file within
// maxTokenFileBytes.
func readToken(path string) (string, error) {
	path = expandHome(path)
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
		old, exists, readErr := Read(path)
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

// Merge adds add's destinations to base, and takes each setting add sets.
func Merge(base, add api.AlertsConfig) api.AlertsConfig {
	out := base
	if len(add.Events) > 0 {
		out.Events = add.Events
	}
	if add.Delay != "" {
		out.Delay = add.Delay
	}
	if add.MinTurn != "" {
		out.MinTurn = add.MinTurn
	}
	if add.Detail != nil {
		out.Detail = add.Detail
	}
	if add.QuietWhenTyping != nil {
		out.QuietWhenTyping = add.QuietWhenTyping
	}
	out.Destinations = append(append([]api.AlertDestination(nil), base.Destinations...), add.Destinations...)
	return out
}

// Hidden stands in for a secret in a redacted config.
const Hidden = "(hidden)"

// Redact hides every secret in c: tokens, header values, and the path and
// query of each address, which for ntfy topics and chat webhooks are the
// secret. Commands are kept, so keep secrets out of them.
func Redact(c api.AlertsConfig) api.AlertsConfig {
	out := c
	out.Destinations = make([]api.AlertDestination, len(c.Destinations))
	for i, d := range c.Destinations {
		if d.Token != "" {
			d.Token = Hidden
		}
		if d.URL != "" {
			d.URL = RedactURL(d.URL)
		}
		if d.Click != "" {
			d.Click = RedactClickURL(d.Click)
		}
		if len(d.Headers) > 0 {
			h := make(map[string]string, len(d.Headers))
			for k := range d.Headers {
				h[k] = Hidden
			}
			d.Headers = h
		}
		out.Destinations[i] = d
	}
	return out
}

// RedactURL keeps an address's scheme and host, and hides the rest.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return Hidden
	}
	s := u.Scheme + "://" + u.Host
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		s += "/…"
	}
	return s
}

// RedactClickURL keeps an SSH click link's user and host visible while hiding
// path and query parts on other schemes.
func RedactClickURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || (u.Host == "" && u.Opaque == "") {
		return Hidden
	}
	if strings.EqualFold(u.Scheme, "ssh") && u.Host != "" {
		s := "ssh://"
		if u.User != nil && u.User.Username() != "" {
			s += u.User.Username() + "@"
		}
		s += u.Host
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			s += "/…"
		}
		return s
	}
	if u.Host == "" {
		return u.Scheme + ":…"
	}
	return RedactURL(raw)
}

// WithDefaults fills in each setting c leaves out, so a reader sees what is
// in effect.
func WithDefaults(c api.AlertsConfig) api.AlertsConfig {
	if len(c.Events) == 0 {
		c.Events = append([]string(nil), DefaultEvents...)
	}
	if c.Delay == "" {
		c.Delay = DefaultDelay.String()
	}
	if c.MinTurn == "" {
		c.MinTurn = DefaultMinTurn.String()
	}
	if c.Detail == nil {
		off := false
		c.Detail = &off
	}
	if c.QuietWhenTyping == nil {
		on := true
		c.QuietWhenTyping = &on
	}
	return c
}
