package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// baselineFiles are the home-directory startup and SSH files hashed at
// `host add` and checked again at `host rm --purge` (isolation spec 14.12).
var baselineFiles = []string{
	"~/.bashrc",
	"~/.profile",
	"~/.bash_profile",
	"~/.zshrc",
	"~/.config/fish/config.fish",
	"~/.ssh/authorized_keys",
	"~/.ssh/rc",
}

// BaselineFiles returns a fresh copy of the home-directory startup and SSH
// files hashed at `host add` and checked again at `host rm --purge`.
func BaselineFiles() []string { return slices.Clone(baselineFiles) }

// HostBaseline is the read-only snapshot captured when a host is added and
// compared against the host after `host rm --purge` (isolation spec 14.12).
// Only file hashes, unit names and the crontab hash are recorded; no file
// contents leave the host.
type HostBaseline struct {
	Version      int               `json:"v"`
	CapturedAt   time.Time         `json:"captured_at"`
	Files        map[string]string `json:"files"`
	SystemdUnits []string          `json:"systemd_units,omitempty"`
	CrontabHash  string            `json:"crontab_hash"`
}

// BaselinePath returns the laptop path of host's saved baseline snapshot.
func BaselinePath(hostName string) string { return DefaultStore().BaselinePath(hostName) }

// BaselineProbeCommand returns the read-only POSIX shell command that hashes
// BaselineFiles, lists ~/.config/systemd/user/, and hashes `crontab -l`.
// It avoids backslash-escape literals so wrapper shells that echo arguments do
// not split the command line.
func BaselineProbeCommand() string {
	var b strings.Builder
	b.WriteString(`hf() { if [ ! -e "$1" ]; then echo MISSING; return; fi; `)
	b.WriteString(`if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; `)
	b.WriteString(`elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'; `)
	b.WriteString(`else cksum "$1" | awk '{print $1":"$2}'; fi; }; `)
	for _, label := range baselineFiles {
		rel := strings.TrimPrefix(label, "~/")
		fmt.Fprintf(&b, "echo \"FILE\t%s\t$(hf \"$HOME/%s\")\"; ", label, rel)
	}
	b.WriteString(`if [ -d "$HOME/.config/systemd/user" ]; then `)
	b.WriteString("ls -1A \"$HOME/.config/systemd/user\" 2>/dev/null | LC_ALL=C sort | while IFS= read -r u; do [ -n \"$u\" ] && echo \"UNIT\t$u\"; done; ")
	b.WriteString(`fi; `)
	b.WriteString(`if command -v crontab >/dev/null 2>&1 && out="$(crontab -l 2>/dev/null)"; then `)
	b.WriteString(`if command -v sha256sum >/dev/null 2>&1; then h="$(echo "$out" | sha256sum | awk '{print $1}')"; `)
	b.WriteString(`elif command -v shasum >/dev/null 2>&1; then h="$(echo "$out" | shasum -a 256 | awk '{print $1}')"; `)
	b.WriteString(`else h="$(echo "$out" | cksum | awk '{print $1":"$2}')"; fi; `)
	b.WriteString("echo \"CRONTAB\t$h\"; else echo \"CRONTAB\tNONE\"; fi")
	return b.String()
}

// CaptureBaseline runs the read-only baseline probe on t and parses its output.
func CaptureBaseline(ctx context.Context, t Transport) (HostBaseline, error) {
	out, err := t.Run(ctx, BaselineProbeCommand(), nil)
	if err != nil {
		return HostBaseline{}, fmt.Errorf("read host baseline: %w", err)
	}
	return ParseBaselineOutput(out, time.Now().UTC())
}

// ParseBaselineOutput parses the stdout of BaselineProbeCommand.
func ParseBaselineOutput(out []byte, now time.Time) (HostBaseline, error) {
	b := HostBaseline{
		Version:     1,
		CapturedAt:  now,
		Files:       map[string]string{},
		CrontabHash: "NONE",
	}
	sawAny := false
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		switch parts[0] {
		case "FILE":
			if len(parts) >= 3 {
				b.Files[parts[1]] = strings.TrimSpace(parts[2])
				sawAny = true
			}
		case "UNIT":
			if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
				b.SystemdUnits = append(b.SystemdUnits, strings.TrimSpace(parts[1]))
				sawAny = true
			}
		case "CRONTAB":
			if len(parts) >= 2 {
				b.CrontabHash = strings.TrimSpace(parts[1])
				sawAny = true
			}
		}
	}
	if !sawAny {
		return HostBaseline{}, errors.New("host baseline probe returned no data")
	}
	slices.Sort(b.SystemdUnits)
	b.SystemdUnits = slices.Compact(b.SystemdUnits)
	return b, nil
}

// SaveBaseline atomically writes host's baseline snapshot under s with mode 0600.
func (s *Store) SaveBaseline(hostName string, b HostBaseline) error {
	dir := s.HostStateDir(hostName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return lockDirError(dir, err)
	}
	if b.Version == 0 {
		b.Version = 1
	}
	if b.CapturedAt.IsZero() {
		b.CapturedAt = s.now().UTC()
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return fmt.Errorf("encode baseline: %w", err)
	}
	raw = append(raw, '\n')
	return writePrivateAtomic(s.BaselinePath(hostName), raw)
}

// SaveBaseline atomically writes host's baseline snapshot with mode 0600.
func SaveBaseline(hostName string, b HostBaseline) error {
	return DefaultStore().SaveBaseline(hostName, b)
}

// maxBaselineBytes caps saved host baseline JSON snapshots read from disk.
var maxBaselineBytes int64 = 1 << 20

// LoadBaseline reads host's saved baseline snapshot under s. Returns
// (zero, false, nil) when no baseline exists.
func (s *Store) LoadBaseline(hostName string) (HostBaseline, bool, error) {
	p := s.BaselinePath(hostName)
	raw, err := readBoundedRegularFile(p, maxBaselineBytes)
	if errors.Is(err, os.ErrNotExist) {
		return HostBaseline{}, false, nil
	}
	if err != nil {
		return HostBaseline{}, false, fmt.Errorf("read %s: %w", p, err)
	}
	var b HostBaseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return HostBaseline{}, false, fmt.Errorf("parse %s: %w", p, err)
	}
	return b, true, nil
}

// LoadBaseline reads host's saved baseline snapshot. Returns (zero, false, nil)
// when no baseline exists.
func LoadBaseline(hostName string) (HostBaseline, bool, error) {
	return DefaultStore().LoadBaseline(hostName)
}

// DeleteBaseline removes host's saved baseline snapshot under s if present.
func (s *Store) DeleteBaseline(hostName string) error {
	p := s.BaselinePath(hostName)
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &UserError{
			Msg:  fmt.Sprintf("cannot remove baseline %s: %v", p, err),
			Hint: fmt.Sprintf("Remove %s and try again.", p),
			Code: "cleanup_failed",
		}
	}
	return nil
}

// DeleteBaseline delegates to the default Store.
func DeleteBaseline(hostName string) error { return DefaultStore().DeleteBaseline(hostName) }

// DiffBaseline returns the sorted list of items that changed between before
// and after and are not explained by ignoreUnits (isolation spec 14.12).
func DiffBaseline(before, after HostBaseline, ignoreUnits []string) []string {
	var changed []string
	for _, f := range baselineFiles {
		bVal, bOK := before.Files[f]
		aVal, aOK := after.Files[f]
		if bOK && aOK && bVal != aVal {
			changed = append(changed, f)
		}
	}
	ignore := make(map[string]bool, len(ignoreUnits))
	for _, u := range ignoreUnits {
		ignore[u] = true
	}
	beforeUnits := make(map[string]bool, len(before.SystemdUnits))
	for _, u := range before.SystemdUnits {
		if !ignore[u] {
			beforeUnits[u] = true
		}
	}
	afterUnits := make(map[string]bool, len(after.SystemdUnits))
	for _, u := range after.SystemdUnits {
		if !ignore[u] {
			afterUnits[u] = true
		}
	}
	for u := range afterUnits {
		if !beforeUnits[u] {
			changed = append(changed, "~/.config/systemd/user/"+u)
		}
	}
	for u := range beforeUnits {
		if !afterUnits[u] {
			changed = append(changed, "~/.config/systemd/user/"+u)
		}
	}
	if before.CrontabHash != "" && after.CrontabHash != "" && before.CrontabHash != after.CrontabHash {
		changed = append(changed, "crontab")
	}
	sort.Strings(changed)
	return changed
}

func writePrivateAtomic(dst string, data []byte) error {
	return writePrivateAtomicImpl(dst, data, nil)
}

func writePrivateAtomicContext(ctx context.Context, dst string, data []byte) error {
	return writePrivateAtomicImpl(dst, data, ctx.Err)
}

func writePrivateAtomicImpl(dst string, data []byte, checkCancel func() error) error {
	if checkCancel != nil {
		if err := checkCancel(); err != nil {
			return err
		}
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, filepath.Base(dst)+".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", dst, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", dst, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	if checkCancel != nil {
		if err := checkCancel(); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	cleanup = false
	return nil
}
