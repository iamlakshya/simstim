package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"

	tomlv2 "github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/brand"
)

func loadHostsFile() (hostsFile, error) {
	b, exists, err := ReadConfigFile(hostsPath())
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) {
			return hostsFile{}, readErrToUser(re)
		}
		return hostsFile{}, fmt.Errorf("read %s: %w", hostsPath(), err)
	}
	if !exists {
		return hostsFile{}, nil
	}
	var f hostsFile
	ins, err := DecodeConfigLoose(hostsPath(), b, &f)
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) {
			return hostsFile{}, readErrToUser(re)
		}
		return hostsFile{}, tomlError(hostsPath(), err)
	}
	if len(ins.Aliases) > 0 {
		return hostsFile{}, aliasError(hostsPath(), ins.Aliases[0])
	}
	return f, nil
}

// LoadHosts reads the saved hosts. A file that cannot be read, is not a
// regular file, or is larger than 1 MiB fails with KindFailed. A file that
// does not decode or defines two case-folded spellings of one field fails
// with KindUsage and points to `config check` (cli-spec 13.4).
func LoadHosts() ([]Host, error) {
	f, err := loadHostsFile()
	if err != nil {
		return nil, err
	}
	return f.Hosts, nil
}

// LoadHostsWithDefault reads the saved hosts and the top-level `default` key
// from hosts.toml in a single read.
func LoadHostsWithDefault() ([]Host, string, error) {
	f, err := loadHostsFile()
	if err != nil {
		return nil, "", err
	}
	return f.Hosts, f.Default, nil
}

// LoadDefaultHost reads the top-level `default` key from hosts.toml.
func LoadDefaultHost() (string, error) {
	f, err := loadHostsFile()
	if err != nil {
		return "", err
	}
	return f.Default, nil
}

// SaveHosts writes the saved hosts. It is the one function that writes
// hosts.toml, and it writes nothing once ctx has ended: a cancel that came
// before the save keeps the file as it was (StoppedError).
func SaveHosts(ctx context.Context, hosts []Host) error {
	if err := ctx.Err(); err != nil {
		return stoppedBefore("save the hosts", err)
	}
	unlock, err := lockHostsFile(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return lockedSaveHosts(ctx, hosts)
}

func lockedSaveHosts(ctx context.Context, hosts []Host) error {
	var def string
	if existing, err := loadHostsFile(); err == nil {
		def = preservedDefaultHost(existing.Default, hosts)
	}
	return lockedSaveHostsFile(ctx, hostsFile{Default: def, Hosts: hosts})
}

func lockedSaveHostsFile(ctx context.Context, hf hostsFile) error {
	if err := ctx.Err(); err != nil {
		return stoppedBefore("save the hosts", err)
	}
	cp := make([]Host, len(hf.Hosts))
	copy(cp, hf.Hosts)
	sort.Slice(cp, func(i, j int) bool { return cp[i].Name < cp[j].Name })
	hf.Hosts = cp
	if err := os.MkdirAll(ConfigDir(), 0o700); err != nil {
		return saveHostsError(ConfigDir(), err)
	}
	f, err := os.CreateTemp(ConfigDir(), "hosts.toml.tmp-*")
	if err != nil {
		return saveHostsError(ConfigDir(), err)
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
		return saveHostsError(ConfigDir(), err)
	}
	fmt.Fprintf(f, "# Hosts for %s. Edit with `%s host`.\n\n", brand.DisplayName, brand.Name)
	if err := tomlv2.NewEncoder(f).Encode(hf); err != nil {
		_ = f.Close()
		return saveHostsError(ConfigDir(), err)
	}
	if err := f.Close(); err != nil {
		return saveHostsError(ConfigDir(), err)
	}
	if err := ctx.Err(); err != nil {
		return stoppedBefore("save the hosts", err)
	}
	if err := os.Rename(tmp, hostsPath()); err != nil {
		return saveHostsError(ConfigDir(), err)
	}
	cleanup = false
	return nil
}

func saveHostsError(dir string, err error) error {
	return &UserError{
		Msg:  fmt.Sprintf("cannot save hosts.toml: %v", err),
		Hint: fmt.Sprintf("Make %s writable, then try again.", dir),
		Code: "hosts_write",
	}
}
