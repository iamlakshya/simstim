package client

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// MergeSSHKeyLayers combines ssh_keys lists from config.toml, hosts.toml and
// session flags in order. An entry starting with "!" drops any earlier entry
// with that name (isolation spec 8.1).
func MergeSSHKeyLayers(layers ...[]string) ([]string, error) {
	var out []string
	for _, layer := range layers {
		for _, raw := range layer {
			item := strings.TrimSpace(raw)
			if item == "" {
				continue
			}
			drop := false
			if rest, ok := strings.CutPrefix(item, "!"); ok {
				drop = true
				item = strings.TrimSpace(rest)
			}
			if !ValidSecretName(item) {
				return nil, &UserError{
					Msg:  fmt.Sprintf("%q cannot name an SSH key", raw),
					Hint: "Use letters, digits and underscores, as in DEPLOY_KEY (or !DEPLOY_KEY to drop an inherited key).",
					Code: "bad_secret",
					Kind: KindUsage,
				}
			}
			if drop {
				out = slices.DeleteFunc(out, func(n string) bool { return n == item })
				continue
			}
			if !slices.Contains(out, item) {
				out = append(out, item)
			}
		}
	}
	return out, nil
}

// ResolveSSHKeys merges ssh_keys across config.toml, hosts.toml and session
// flags, validates that every resulting name exists in [secrets] with
// kind = "ssh-key", and enforces the host grant gate before any key command
// runs (isolation spec 7.9, 9.3, 14.8.2).
func ResolveSSHKeys(s Settings, h Host, session []string) ([]string, error) {
	var hostKeys []string
	if h.Sandbox != nil {
		hostKeys = h.Sandbox.SSHKeys
	}
	names, err := MergeSSHKeyLayers(s.Sandbox.SSHKeys, hostKeys, session)
	if err != nil {
		return nil, err
	}
	if err := ValidateSSHKeyNames(s, names); err != nil {
		return nil, err
	}
	if err := CheckSSHKeyGrant(s, h, names); err != nil {
		return nil, err
	}
	return names, nil
}

func lookupSSHKeyConfig(s Settings, name, cfgPath string) (SecretConfig, error) {
	cfg, ok, err := s.SecretConfig(name)
	if err != nil {
		return SecretConfig{}, &UserError{Msg: err.Error(), Hint: configCheckHint(), Code: "bad_config", Kind: KindUsage}
	}
	if !ok {
		return SecretConfig{}, &UserError{
			Msg:  fmt.Sprintf("no secret named %s in config.toml", name),
			Hint: fmt.Sprintf("Add [secrets.%s] with run = \"<command>\" and kind = \"ssh-key\" in %s.", name, cfgPath),
			Code: "secret_not_found",
			Kind: KindNotFound,
		}
	}
	return cfg, nil
}

// ValidateSSHKeyNames verifies that every name in names is defined in [secrets]
// with kind = "ssh-key" (spec 7.9, 9.3).
func ValidateSSHKeyNames(s Settings, names []string) error {
	return validateSSHKeyNamesAt(s, names, settingsPath())
}

func validateSSHKeyNamesAt(s Settings, names []string, cfgPath string) error {
	for _, name := range names {
		if !ValidSecretName(name) {
			return &UserError{
				Msg:  fmt.Sprintf("%q cannot name an SSH key", name),
				Hint: "Use letters, digits and underscores, as in DEPLOY_KEY.",
				Code: "bad_secret",
				Kind: KindUsage,
			}
		}
		cfg, err := lookupSSHKeyConfig(s, name, cfgPath)
		if err != nil {
			return err
		}
		if cfg.Run == "" {
			return &UserError{
				Msg:  fmt.Sprintf("no secret named %s in config.toml", name),
				Hint: fmt.Sprintf("Add [secrets.%s] with run = \"<command>\" and kind = \"ssh-key\" in %s.", name, cfgPath),
				Code: "secret_not_found",
				Kind: KindNotFound,
			}
		}
		if cfg.Kind != SecretKindSSHKey {
			return &UserError{
				Msg:  name + " is not an SSH key",
				Hint: fmt.Sprintf(`Add kind = "ssh-key" to [secrets.%s] in config.toml.`, name),
				Code: "ssh_key_kind",
				Kind: KindUsage,
			}
		}
	}
	return nil
}

// CheckSSHKeyGrant enforces the host trust / on_hosts grant gate for SSH keys
// before any key is fetched or sent to host h (spec 7.9, 14.8, reuse.md 5).
// An untrusted host never receives an SSH key unless [secrets.NAME].on_hosts
// explicitly names h.Name. If on_hosts is set, only listed hosts may receive
// the key even when other hosts are marked trusted.
func CheckSSHKeyGrant(s Settings, h Host, names []string) error {
	return checkSSHKeyGrantAt(s, h, names, settingsPath())
}

func checkSSHKeyGrantAt(s Settings, h Host, names []string, cfgPath string) error {
	for _, name := range names {
		if _, err := lookupSSHKeyConfig(s, name, cfgPath); err != nil {
			return err
		}
	}
	return CheckSecretGrant(s, h, names)
}

// CheckPlainSecretsNotSSHKeys refuses passing a secret with kind = "ssh-key"
// as an environment or HTTP secret so private key material never enters a
// session's environment.
func CheckPlainSecretsNotSSHKeys(s Settings, names []string) error {
	for _, name := range names {
		cfg, ok, err := s.SecretConfig(name)
		if err != nil || !ok {
			continue
		}
		if cfg.Kind == SecretKindSSHKey {
			return &UserError{
				Msg:  name + ` has kind = "ssh-key" and cannot be passed as an environment secret`,
				Hint: fmt.Sprintf("Pass --ssh-key %s or list %q under [sandbox] ssh_keys instead.", name, name),
				Code: "ssh_key_kind",
				Kind: KindUsage,
			}
		}
	}
	return nil
}

// ValidateSSHKeyMaterial verifies that raw parses as an unencrypted OpenSSH or
// PEM private key before it leaves the laptop. Temporary bytes are zeroized.
func ValidateSSHKeyMaterial(name string, raw api.Secret) error {
	buf := []byte(raw)
	defer clear(buf)
	if _, err := ssh.ParseRawPrivateKey(buf); err != nil {
		var passErr *ssh.PassphraseMissingError
		if errors.As(err, &passErr) {
			return &UserError{
				Msg:  fmt.Sprintf("SSH key %s is encrypted with a passphrase", name),
				Hint: fmt.Sprintf("Use an unencrypted deploy key or decrypt it in [secrets.%s].run.", name),
				Code: "bad_ssh_key",
				Kind: KindUsage,
			}
		}
		return &UserError{
			Msg:  fmt.Sprintf("SSH key %s is not a valid private key", name),
			Hint: fmt.Sprintf("Check that [secrets.%s].run prints an OpenSSH or PEM private key.", name),
			Code: "bad_ssh_key",
			Kind: KindUsage,
		}
	}
	return nil
}

// RequireSSHKeys checks the host grant gate and helper capability when a
// session requests SSH keys (spec 7.9, 14.8.5). It loads config.toml strictly
// from c's Store so a broken config fails closed.
func (c *Conn) RequireSSHKeys(a NewArgs) error {
	return c.RequireSSHKeysContext(context.Background(), a)
}

// RequireSSHKeysContext checks the host grant gate and helper capability using
// the Store attached to ctx (or c's Store / DefaultStore when none is
// attached). It loads config.toml strictly so a broken config fails closed.
func (c *Conn) RequireSSHKeysContext(ctx context.Context, a NewArgs) error {
	if len(a.SSHKeys) == 0 {
		return nil
	}
	st := c.storeFor(ctx)
	s, err := st.LoadSettingsStrict()
	if err != nil {
		return err
	}
	return c.requireSSHKeysWithSettingsAt(s, a, st.SettingsPath())
}

// RequireSSHKeysWithSettings checks the host grant gate and helper capability
// against already-loaded settings s.
func (c *Conn) RequireSSHKeysWithSettings(s Settings, a NewArgs) error {
	return c.requireSSHKeysWithSettingsAt(s, a, c.store().SettingsPath())
}

func (c *Conn) requireSSHKeysWithSettingsAt(s Settings, a NewArgs, cfgPath string) error {
	if len(a.SSHKeys) == 0 {
		return nil
	}
	if err := validateSSHKeyNamesAt(s, a.SSHKeys, cfgPath); err != nil {
		return err
	}
	if err := checkSSHKeyGrantAt(s, c.effectiveHost(), a.SSHKeys, cfgPath); err != nil {
		return err
	}
	if !c.HasFeature(api.FeatureSSHKey) {
		return &UserError{
			Msg:  "the helper on " + c.Host.Name + " is too old for sandbox SSH keys",
			Hint: brand.Name + " host add " + ShellQuote(c.Host.Name) + " (updates the helper)",
			Code: "wall_helper_old",
		}
	}
	return nil
}
