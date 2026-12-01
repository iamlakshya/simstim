package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	tomlv2 "github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/brand"
)

func (s *Store) loadHostsFile() (hostsFile, error) {
	path := s.HostsPath()
	b, exists, err := ReadConfigFile(path)
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) {
			return hostsFile{}, readErrToUser(re)
		}
		return hostsFile{}, fmt.Errorf("read %s: %w", path, err)
	}
	if !exists {
		return hostsFile{}, nil
	}
	var f hostsFile
	ins, err := DecodeConfigLoose(path, b, &f)
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) {
			return hostsFile{}, readErrToUser(re)
		}
		return hostsFile{}, tomlError(path, err)
	}
	if len(ins.Aliases) > 0 {
		return hostsFile{}, aliasError(path, ins.Aliases[0])
	}
	return f, nil
}

// LoadHosts reads the saved hosts. A file that cannot be read, is not a
// regular file, or is larger than 1 MiB fails with KindFailed. A file that
// does not decode or defines two case-folded spellings of one field fails
// with KindUsage and points to `config check` (cli-spec 13.4).
func (s *Store) LoadHosts() ([]Host, error) {
	f, err := s.loadHostsFile()
	if err != nil {
		return nil, err
	}
	return f.Hosts, nil
}

// LoadHostsWithDefault reads the saved hosts and the top-level `default` key
// from hosts.toml in a single read.
func (s *Store) LoadHostsWithDefault() ([]Host, string, error) {
	f, err := s.loadHostsFile()
	if err != nil {
		return nil, "", err
	}
	return f.Hosts, f.Default, nil
}

// LoadDefaultHost reads the top-level `default` key from hosts.toml.
func (s *Store) LoadDefaultHost() (string, error) {
	f, err := s.loadHostsFile()
	if err != nil {
		return "", err
	}
	return f.Default, nil
}

// SaveHosts writes the saved hosts. It is the one function that writes
// hosts.toml, and it writes nothing once ctx has ended: a cancel that came
// before the save keeps the file as it was (StoppedError).
func (s *Store) SaveHosts(ctx context.Context, hosts []Host) error {
	if err := ctx.Err(); err != nil {
		return stoppedBefore("save the hosts", err)
	}
	unlock, err := s.lockHostsFile(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return s.lockedSaveHosts(ctx, hosts)
}

func (s *Store) lockedSaveHosts(ctx context.Context, hosts []Host) error {
	existing, err := s.loadHostsFile()
	if err != nil {
		return err
	}
	def := preservedDefaultHost(existing.Default, hosts)
	return s.lockedSaveHostsFile(ctx, hostsFile{Default: def, Hosts: hosts})
}

func (s *Store) lockedSaveHostsFile(ctx context.Context, hf hostsFile) error {
	if err := ctx.Err(); err != nil {
		return stoppedBefore("save the hosts", err)
	}
	cp := make([]Host, len(hf.Hosts))
	copy(cp, hf.Hosts)
	sort.Slice(cp, func(i, j int) bool { return cp[i].Name < cp[j].Name })
	hf.Hosts = cp
	dir := s.ConfigDir()
	var buf bytes.Buffer
	if _, err := fmt.Fprintf(&buf, "# Hosts for %s. Edit with `%s host`.\n\n", brand.DisplayName, brand.Name); err != nil {
		return saveHostsError(dir, err)
	}
	if err := tomlv2.NewEncoder(&buf).Encode(hf); err != nil {
		return saveHostsError(dir, err)
	}
	if err := writeAtomicFileMode(ctx, s.HostsPath(), buf.Bytes(), 0o600); err != nil {
		if ctx.Err() != nil {
			return stoppedBefore("save the hosts", ctx.Err())
		}
		return saveHostsError(dir, err)
	}
	return nil
}

// writeAtomicFileMode writes data to dst atomically with permissions mode,
// refusing to rename if ctx was cancelled before the rename.
func writeAtomicFileMode(ctx context.Context, dst string, data []byte, mode os.FileMode) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("write %s: %w", dst, err)
		}
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(dst)+".tmp-*")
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
	if err := f.Chmod(mode); err != nil {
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
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("write %s: %w", dst, err)
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	cleanup = false
	return nil
}

// LoadHosts reads the saved hosts from the default Store.
func LoadHosts() ([]Host, error) { return DefaultStore().LoadHosts() }

// LoadHostsWithDefault reads the saved hosts and top-level `default` key from
// the default Store.
func LoadHostsWithDefault() ([]Host, string, error) { return DefaultStore().LoadHostsWithDefault() }

// LoadDefaultHost reads the top-level `default` key from the default Store.
func LoadDefaultHost() (string, error) { return DefaultStore().LoadDefaultHost() }

// SaveHosts writes the saved hosts in the default Store.
func SaveHosts(ctx context.Context, hosts []Host) error { return DefaultStore().SaveHosts(ctx, hosts) }

func saveHostsError(dir string, err error) error {
	return &UserError{
		Msg:  fmt.Sprintf("cannot save hosts.toml: %v", err),
		Hint: fmt.Sprintf("Make %s writable, then try again.", dir),
		Code: "hosts_write",
	}
}
