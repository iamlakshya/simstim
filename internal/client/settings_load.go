package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	tomlv2 "github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/brand"
)

// LoadSettings reads the settings, with defaults for anything missing. If
// config.toml is unreadable, broken or defines case-folded aliases of one
// field, it returns the defaults. Callers that want the warning use
// LoadSettingsChecked.
func (s *Store) LoadSettings() Settings {
	st, _ := s.LoadSettingsChecked()
	return st
}

// LoadSettingsChecked reads config.toml once as a bounded regular file and
// returns the effective settings plus a warning when the file could not be
// used (docs/contributing/cli-spec.md 13.4).
func (s *Store) LoadSettingsChecked() (Settings, string) {
	d := DefaultSettings()
	path := s.SettingsPath()
	b, exists, err := ReadConfigFile(path)
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) && re.Code == "too_large" {
			return d, fmt.Sprintf("config.toml %s, so its settings are not used", re.Msg)
		}
		return d, "config.toml cannot be read, so its settings are not used"
	}
	if !exists {
		return d, ""
	}
	var out Settings
	ins, err := DecodeConfigLoose(path, b, &out)
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) && re.Code == "too_large" {
			return d, fmt.Sprintf("config.toml %s, so its settings are not used", re.Msg)
		}
		var de *tomlv2.DecodeError
		if errors.As(err, &de) {
			if line, _ := de.Position(); line > 0 {
				return d, fmt.Sprintf("config.toml has an error on line %d, so its settings are not used", line)
			}
		}
		return d, "config.toml has an error, so its settings are not used"
	}
	if len(ins.Aliases) > 0 {
		a := ins.Aliases[0]
		scope := "at the top level"
		if a.Table != "" {
			scope = "in [" + a.Table + "]"
		}
		return d, fmt.Sprintf("config.toml names %q and %q for the same setting %s, so its settings are not used", a.First, a.Second, scope)
	}
	applySettingsDefaults(&out, d)
	return out, ""
}

// LoadSettingsStrict reads config.toml strictly, failing with exit code 2
// (KindUsage) and "Try: <brand> config check" whenever config.toml cannot be
// parsed or has an error (isolation spec 8.2 rule 4, cli-spec 13.4). Missing
// config.toml returns DefaultSettings().
func (s *Store) LoadSettingsStrict() (Settings, error) {
	out, err := s.LoadSettingsRawStrict()
	if err != nil {
		return Settings{}, err
	}
	applySettingsDefaults(&out, DefaultSettings())
	return out, nil
}

// LoadSettingsRawStrict reads config.toml strictly WITHOUT filling built-in
// defaults so policy layer merging can tell unset keys from explicit values.
func (s *Store) LoadSettingsRawStrict() (Settings, error) {
	path := s.SettingsPath()
	b, exists, err := ReadConfigFile(path)
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) {
			return Settings{}, &UserError{
				Msg:  "config.toml " + re.Msg,
				Hint: brand.Name + " config check",
				Code: re.Code,
				Kind: KindUsage,
			}
		}
		return Settings{}, &UserError{
			Msg:  "config.toml cannot be read: " + err.Error(),
			Hint: brand.Name + " config check",
			Code: "bad_config",
			Kind: KindUsage,
		}
	}
	if !exists {
		return Settings{}, nil
	}
	var out Settings
	ins, err := DecodeConfigLoose(path, b, &out)
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) {
			return Settings{}, &UserError{
				Msg:  "config.toml " + re.Msg,
				Hint: brand.Name + " config check",
				Code: re.Code,
				Kind: KindUsage,
			}
		}
		return Settings{}, &UserError{
			Msg:  "config.toml cannot be parsed: " + err.Error(),
			Hint: brand.Name + " config check",
			Code: "bad_config",
			Kind: KindUsage,
		}
	}
	if len(ins.Aliases) > 0 {
		a := ins.Aliases[0]
		scope := "at the top level"
		if a.Table != "" {
			scope = "in [" + a.Table + "]"
		}
		return Settings{}, &UserError{
			Msg:  fmt.Sprintf("config.toml names %q and %q for the same setting %s", a.First, a.Second, scope),
			Hint: brand.Name + " config check",
			Code: "duplicate_key",
			Kind: KindUsage,
		}
	}
	return out, nil
}

// LoadSettings delegates to the default Store.
func LoadSettings() Settings { return DefaultStore().LoadSettings() }

// LoadSettingsChecked delegates to the default Store.
func LoadSettingsChecked() (Settings, string) { return DefaultStore().LoadSettingsChecked() }

// LoadSettingsStrict delegates to the default Store.
func LoadSettingsStrict() (Settings, error) { return DefaultStore().LoadSettingsStrict() }

// LoadSettingsRawStrict delegates to the default Store.
func LoadSettingsRawStrict() (Settings, error) { return DefaultStore().LoadSettingsRawStrict() }

func applySettingsDefaults(s *Settings, d Settings) {
	fill := func(dst *string, def string) {
		if *dst == "" {
			*dst = def
		}
	}
	fill(&s.UI.Motion, d.UI.Motion)
	fill(&s.Attach.DetachKey, d.Attach.DetachKey)
	fill(&s.Attach.ImagePasteKey, d.Attach.ImagePasteKey)
	fill(&s.Attach.Scrollback, d.Attach.Scrollback)
	fill(&s.Sessions.MemoryMax, d.Sessions.MemoryMax)
	fill(&s.Sessions.Pull, d.Sessions.Pull)
	fill(&s.Sessions.ForwardPorts, d.Sessions.ForwardPorts)
	fill(&s.Sandbox.Preset, d.Sandbox.Preset)
	fill(&s.Sandbox.Paste, d.Sandbox.Paste)
	fill(&s.Sandbox.PackageManagers, d.Sandbox.PackageManagers)
	if s.Sandbox.KeepCaches == nil {
		s.Sandbox.KeepCaches = d.Sandbox.KeepCaches
	}
	if s.Sandbox.Decoys == nil {
		s.Sandbox.Decoys = d.Sandbox.Decoys
	}
	fill(&s.Sandbox.CopyMax, d.Sandbox.CopyMax)
	fill(&s.Sandbox.CPMax, d.Sandbox.CPMax)
	fill(&s.Sandbox.SeedMax, d.Sandbox.SeedMax)
	fill(&s.Sandbox.System, d.Sandbox.System)
	fill(&s.Sandbox.PullMax, d.Sandbox.PullMax)
	fill(&s.Sandbox.CPMax, d.Sandbox.CPMax)
	if s.Network.LAN == nil {
		s.Network.LAN = d.Network.LAN
	}
	fill(&s.Network.Unknown, d.Network.Unknown)
	fill(&s.Network.Hold, d.Network.Hold)
	fill(&s.Network.AskOpen, d.Network.AskOpen)
	fill(&s.Network.MinReleaseAge, d.Network.MinReleaseAge)
	fill(&s.Network.UploadBudget, d.Network.UploadBudget)
	fill(&s.Classifier.Judge, d.Classifier.Judge)
	fill(&s.Classifier.Unsure, d.Classifier.Unsure)
	fill(&s.Classifier.MaxScope, d.Classifier.MaxScope)
	fill(&s.Classifier.Timeout, d.Classifier.Timeout)
	if s.Classifier.Rate == nil {
		s.Classifier.Rate = d.Classifier.Rate
	}
	if s.Classifier.RDAP == nil {
		s.Classifier.RDAP = d.Classifier.RDAP
	}
	fill(&s.Images.Fetch, d.Images.Fetch)
	fill(&s.Placement.Strategy, d.Placement.Strategy)
	fill(&s.Placement.Wake, d.Placement.Wake)
}

// UserError is an error with a suggested next step: the message, and the
// "Try:" line (docs/contributing/cli-spec.md, section 4).
type UserError struct {
	Msg  string
	Hint string
	// Code names the error, such as host_not_found. A host sends its own
	// codes, and the client acts on some of them, such as a repository's
	// setup script that needs the user's answer. Data carries what the
	// client needs for that.
	Code string
	Data json.RawMessage
	// Kind sets the exit code. The zero Kind is KindFailed.
	Kind Kind
}

func (e *UserError) Error() string { return e.Msg }

// SplitTarget splits "host/session" into its parts.
func SplitTarget(t string) (host, session string, err error) {
	host, session, ok := strings.Cut(t, "/")
	if !ok || host == "" || session == "" {
		return "", "", &UserError{Msg: fmt.Sprintf("%q is not host/session", t), Hint: brand.Name + " ls", Code: "bad_address", Kind: KindUsage}
	}
	return host, session, nil
}
