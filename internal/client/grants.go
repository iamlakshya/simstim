package client

import (
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// UntrustedSecretError wraps a UserError (Code: "grant_refused", Kind:
// KindRefused) when one or more secrets were refused solely because
// Host.Trusted is false (none of them set on_hosts). Interactive terminal
// flows can catch it and offer to mark the host trusted once (isolation spec
// 14.8).
type UntrustedSecretError struct {
	*UserError
	Host    string
	Secrets []string
}

// Unwrap exposes the underlying *UserError for errors.As.
func (e *UntrustedSecretError) Unwrap() error { return e.UserError }

// CheckSecretsDefined validates every name in names and verifies that each is
// defined in s.Secrets with a non-empty command, without running any command.
func CheckSecretsDefined(s Settings, names []string) error {
	return checkSecretsDefinedAt(s, names, "config.toml")
}

// CheckSecretsDefined validates every name in names against s.Secrets and
// names st.SettingsPath() in the Try hint when a secret is missing.
func (st *Store) CheckSecretsDefined(s Settings, names []string) error {
	return checkSecretsDefinedAt(s, names, st.orDefault().SettingsPath())
}

func checkSecretsDefinedAt(s Settings, names []string, cfgPath string) error {
	if cfgPath == "" {
		cfgPath = "config.toml"
	}
	for _, name := range names {
		if !ValidSecretName(name) {
			return &UserError{
				Msg:  fmt.Sprintf("%q cannot name a secret", name),
				Hint: "Use letters, digits and underscores, as in OPENAI_API_KEY.",
				Code: "bad_secret",
				Kind: KindUsage,
			}
		}
		cfg, ok, err := s.SecretConfig(name)
		if err != nil {
			return &UserError{Msg: err.Error(), Hint: configCheckHint(), Code: "bad_config", Kind: KindUsage}
		}
		if !ok || cfg.Run == "" {
			return &UserError{
				Msg:  fmt.Sprintf("no secret named %s in config.toml", name),
				Hint: fmt.Sprintf("Add %s = \"<the command that prints it>\" under [secrets] in %s.", name, cfgPath),
				Code: "secret_not_found",
				Kind: KindNotFound,
			}
		}
	}
	return nil
}

// CheckSecretGrant enforces the host trust / on_hosts grant gate for secrets
// (plain secrets, bound gateway secrets and sandbox SSH keys) before any
// secret command runs or any secret leaves the laptop (isolation spec 14.8,
// reuse.md section 5).
//
// Rules:
//   - If [secrets.NAME].on_hosts is set, ONLY listed hosts may receive NAME
//     (even if another host has trusted = true). Refusal returns a plain
//     *UserError (Code: "grant_refused", Kind: KindRefused).
//   - Otherwise, if !h.Trusted, the secret is refused with an
//     *UntrustedSecretError wrapping *UserError (Code: "grant_refused",
//     Kind: KindRefused). All on_hosts checks run first so a caller never
//     prompts to trust a host when another secret is disallowed by on_hosts.
func CheckSecretGrant(s Settings, h Host, names []string) error {
	if len(names) == 0 {
		return nil
	}
	var untrusted []string
	allSSHKeys := true
	seen := map[string]bool{}
	for _, name := range names {
		cfg, ok, err := s.SecretConfig(name)
		if err != nil {
			return &UserError{Msg: err.Error(), Hint: configCheckHint(), Code: "bad_config", Kind: KindUsage}
		}
		if handled, gerr := checkSecretHostScope(name, cfg, ok, h); handled {
			if gerr != nil {
				return gerr
			}
			continue
		}
		if !h.Trusted && !seen[name] {
			seen[name] = true
			untrusted = append(untrusted, name)
			if !ok || cfg.Kind != SecretKindSSHKey {
				allSSHKeys = false
			}
		}
	}
	if len(untrusted) == 0 {
		return nil
	}
	noun := "secret"
	if allSSHKeys {
		noun = "SSH key"
		if len(untrusted) > 1 {
			noun = "SSH keys"
		}
	} else if len(untrusted) > 1 {
		noun = "secrets"
	}
	first := untrusted[0]
	ue := &UserError{
		Msg:  fmt.Sprintf("refusing to send %s %s to untrusted host %s", noun, strings.Join(untrusted, ", "), h.Name),
		Hint: fmt.Sprintf("Mark %s trusted (%s host set %s trusted=true), or add on_hosts = [%q] to [secrets.%s] in config.toml.", h.Name, brand.Name, ShellQuote(h.Name), h.Name, first),
		Code: "grant_refused",
		Kind: KindRefused,
	}
	return &UntrustedSecretError{
		UserError: ue,
		Host:      h.Name,
		Secrets:   untrusted,
	}
}

func checkSecretHostScope(name string, cfg SecretConfig, ok bool, h Host) (handled bool, err error) {
	noun := "secret"
	if ok && cfg.Kind == SecretKindSSHKey {
		noun = "SSH key"
	}
	if ok && len(cfg.OnHosts) > 0 {
		if secretOnHostAllowed(cfg.OnHosts, h) {
			return true, nil
		}
		first := cfg.OnHosts[0]
		if ValidHostName(first) {
			first = ShellQuote(first)
		}
		dropKey := "sandbox.secrets"
		if cfg.Kind == SecretKindSSHKey {
			dropKey = "sandbox.ssh_keys"
		}
		hint := fmt.Sprintf("%s new %s, or start without it: --set %s=!%s", brand.Name, first, dropKey, name)
		if h.IsSessionMachine() {
			hint = fmt.Sprintf("%s new %s, add %q to on_hosts in [secrets.%s], or start without it: --set %s=!%s", brand.Name, first, h.Machine.Provider, name, dropKey, name)
		}
		return true, &UserError{
			Msg:  fmt.Sprintf("%s may go only to %s", name, joinEnglish(cfg.OnHosts)),
			Hint: hint,
			Code: "secret_not_here",
			Kind: KindRefused,
		}
	}
	if h.IsSessionMachine() {
		return true, &UserError{
			Msg:  fmt.Sprintf("refusing to send %s %s to per-session %s machine %s", noun, name, h.Machine.Provider, h.Name),
			Hint: fmt.Sprintf("Add on_hosts = [%q] to [secrets.%s] in config.toml, or omit %s.", h.Machine.Provider, name, name),
			Code: "grant_refused",
			Kind: KindRefused,
		}
	}
	return false, nil
}

func secretOnHostAllowed(onHosts []string, h Host) bool {
	if slices.Contains(onHosts, h.Name) {
		return true
	}
	if h.IsSessionMachine() && h.Machine != nil && h.Machine.Provider != "" {
		return slices.Contains(onHosts, h.Machine.Provider)
	}
	return false
}

func sortedSecretKeys(m map[string]api.Secret) []string {
	if len(m) == 0 {
		return nil
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// CheckAlertGrant refuses sending alert tokens or credentialed alert
// destinations to an untrusted host (isolation spec 14.8). Call it before
// running --token-command so a refused command never executes, and again in
// Conn.SetAlerts before the RPC leaves the laptop.
func CheckAlertGrant(h Host, cfg AlertsConfig, hasTokenCmd bool) error {
	if h.Trusted {
		return nil
	}
	if hasTokenCmd {
		return untrustedAlertTokenErr(h)
	}
	for _, d := range cfg.Destinations {
		if d.Token != "" {
			return untrustedAlertTokenErr(h)
		}
		if AlertURLHasCredential(d.URL) || clickURLHasCredential(d.Click) || alertHeadersHaveCredential(d.Headers) {
			return &UserError{
				Msg:  "refusing to send an alert destination with credentials to untrusted host " + h.Name,
				Hint: fmt.Sprintf("Mark %s trusted (%s host set %s trusted=true), or use a destination without credentials.", h.Name, brand.Name, ShellQuote(h.Name)),
				Code: "grant_refused",
				Kind: KindRefused,
			}
		}
	}
	return nil
}

func untrustedAlertTokenErr(h Host) error {
	return &UserError{
		Msg:  "refusing to send an alert token to untrusted host " + h.Name,
		Hint: fmt.Sprintf("Mark %s trusted (%s host set %s trusted=true), or set alerts without a token.", h.Name, brand.Name, ShellQuote(h.Name)),
		Code: "grant_refused",
		Kind: KindRefused,
	}
}

// AlertURLHasCredential reports whether rawURL embeds credentials: HTTP
// userinfo, Slack or Discord incoming webhook secret paths, or authentication
// query parameters. Malformed URLs and query strings fail closed (return true)
// so parsing failures cannot bypass the untrusted-host gate.
func AlertURLHasCredential(rawURL string) bool {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	if u.User != nil {
		return true
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "hooks.slack.com", "hooks.slack-gov.com":
		if strings.HasPrefix(u.Path, "/services/") {
			return true
		}
	case "discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com":
		if strings.HasPrefix(u.Path, "/api/webhooks/") {
			return true
		}
	}
	return queryHasCredential(u)
}

func clickURLHasCredential(rawURL string) bool {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			return true
		}
	}
	return queryHasCredential(u)
}

func queryHasCredential(u *url.URL) bool {
	vals, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return true
	}
	for k := range vals {
		switch strings.ToLower(k) {
		case "token", "auth", "key", "api_key", "apikey", "secret", "password", "passwd", "access_token", "sig", "signature":
			return true
		}
	}
	return false
}

func alertHeadersHaveCredential(headers map[string]string) bool {
	for k := range headers {
		low := strings.ToLower(strings.TrimSpace(k))
		if low == "authorization" || low == "proxy-authorization" || low == "cookie" ||
			strings.Contains(low, "token") || strings.Contains(low, "secret") ||
			strings.Contains(low, "key") || strings.Contains(low, "auth") {
			return true
		}
	}
	return false
}

// RotateSecretsForHost computes the sorted, deduplicated list of secret names
// to rotate when host h is removed (isolation spec 14.8, reuse.md section 5).
// It includes only secrets this host actually received or was configured to
// receive: h.Secrets, its allowed SSH keys, [secrets.NAME] whose on_hosts
// names h, and valid secret names recorded in its sessions' records. It never
// lists unrelated secrets from config.toml.
func RotateSecretsForHost(s Settings, h Host, sessions []Session) []string {
	seen := map[string]bool{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name != "" && ValidSecretName(name) && !seen[name] {
			seen[name] = true
		}
	}
	for _, n := range h.Secrets {
		add(n)
	}
	var hostSSHKeys []string
	if h.Sandbox != nil {
		hostSSHKeys = h.Sandbox.SSHKeys
	}
	for _, raw := range hostSSHKeys {
		raw = strings.TrimSpace(raw)
		if raw != "" && !strings.HasPrefix(raw, "!") {
			add(raw)
		}
	}
	if mergedKeys, err := MergeSSHKeyLayers(s.Sandbox.SSHKeys, hostSSHKeys); err == nil {
		for _, k := range mergedKeys {
			if CheckSecretGrant(s, h, []string{k}) == nil {
				add(k)
			}
		}
	}
	for name := range s.Secrets {
		cfg, ok, err := s.SecretConfig(name)
		if err == nil && ok && secretOnHostAllowed(cfg.OnHosts, h) {
			add(name)
		}
	}
	for _, sess := range sessions {
		for _, n := range sess.Secrets {
			add(n)
		}
		for _, k := range sess.SSHKeys {
			add(k)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
