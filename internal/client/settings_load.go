package client

import (
	"errors"
	"fmt"

	tomlv2 "github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/brand"
)

type settingsLoadIssue struct {
	readErr *ConfigReadError
	decode  bool
	err     error
	alias   *FieldAlias
}

func (s *Store) readAndDecodeSettings() (out Settings, exists bool, issue *settingsLoadIssue) {
	path := s.SettingsPath()
	b, exists, err := ReadConfigFile(path)
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) {
			return Settings{}, exists, &settingsLoadIssue{readErr: re, err: err}
		}
		return Settings{}, exists, &settingsLoadIssue{err: err}
	}
	if !exists {
		return Settings{}, false, nil
	}
	out, issue = decodeSettingsBytes(path, b)
	return out, true, issue
}

func decodeSettingsBytes(path string, b []byte) (out Settings, issue *settingsLoadIssue) {
	ins, err := DecodeConfigLoose(path, b, &out)
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) {
			return Settings{}, &settingsLoadIssue{readErr: re, decode: true, err: err}
		}
		return Settings{}, &settingsLoadIssue{decode: true, err: err}
	}
	if len(ins.Aliases) > 0 {
		a := ins.Aliases[0]
		return Settings{}, &settingsLoadIssue{alias: &a}
	}
	return out, nil
}

func formatSettingsLoadWarning(issue *settingsLoadIssue) string {
	switch {
	case issue.alias != nil:
		a := *issue.alias
		return fmt.Sprintf("config.toml names %q and %q for the same setting %s, so its settings are not used", a.First, a.Second, settingsAliasScope(a))
	case issue.readErr != nil:
		return fmt.Sprintf("config.toml %s, so its settings are not used", issue.readErr.Msg)
	case issue.decode:
		var de *tomlv2.DecodeError
		if errors.As(issue.err, &de) {
			if line, _ := de.Position(); line > 0 {
				return fmt.Sprintf("config.toml has an error on line %d, so its settings are not used", line)
			}
		}
		return "config.toml has an error, so its settings are not used"
	default:
		return "config.toml cannot be read, so its settings are not used"
	}
}

func settingsAliasScope(a FieldAlias) string {
	if a.Table != "" {
		return "in [" + a.Table + "]"
	}
	return "at the top level"
}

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
	out, exists, issue := s.readAndDecodeSettings()
	if issue != nil {
		return d, formatSettingsLoadWarning(issue)
	}
	if !exists {
		return d, ""
	}
	applySettingsDefaults(&out, d)
	return out, ""
}

// FormatSettingsReadWarning formats a config.toml read error using the canonical
// LoadSettingsChecked warning wording.
func FormatSettingsReadWarning(err error) string {
	var re *ConfigReadError
	if errors.As(err, &re) {
		return formatSettingsLoadWarning(&settingsLoadIssue{readErr: re, err: err})
	}
	return formatSettingsLoadWarning(&settingsLoadIssue{err: err})
}

// DecodeSettingsChecked decodes already-read config.toml bytes with loose
// decoding, alias rejection and built-in defaults applied, returning the
// canonical warning when the bytes cannot be used.
func DecodeSettingsChecked(path string, b []byte) (Settings, string) {
	d := DefaultSettings()
	out, issue := decodeSettingsBytes(path, b)
	if issue != nil {
		return d, formatSettingsLoadWarning(issue)
	}
	applySettingsDefaults(&out, d)
	return out, ""
}

// LoadSettingsStrict reads config.toml strictly, failing with exit code 2
// (KindUsage) and "Try: <brand> config check" whenever config.toml cannot be
// parsed or has an error (isolation spec 8.2 rule 4, cli-spec 13.4). Missing
// config.toml returns DefaultSettings().
func (s *Store) LoadSettingsStrict() (Settings, error) {
	merged, _, err := s.LoadSettingsPairStrict()
	return merged, err
}

// LoadSettingsPairStrict reads and parses config.toml once, returning both
// default-filled settings and the raw settings without filled defaults.
func (s *Store) LoadSettingsPairStrict() (merged, raw Settings, err error) {
	raw, err = s.LoadSettingsRawStrict()
	if err != nil {
		return Settings{}, Settings{}, err
	}
	merged = raw
	applySettingsDefaults(&merged, DefaultSettings())
	return merged, raw, nil
}

// LoadSettingsRawStrict reads config.toml strictly WITHOUT filling built-in
// defaults so policy layer merging can tell unset keys from explicit values.
func (s *Store) LoadSettingsRawStrict() (Settings, error) {
	out, exists, issue := s.readAndDecodeSettings()
	if issue != nil {
		switch {
		case issue.alias != nil:
			a := *issue.alias
			return Settings{}, &UserError{
				Msg:  fmt.Sprintf("config.toml names %q and %q for the same setting %s", a.First, a.Second, settingsAliasScope(a)),
				Hint: brand.Name + " config check",
				Code: "duplicate_key",
				Kind: KindUsage,
			}
		case issue.readErr != nil:
			return Settings{}, &UserError{
				Msg:  "config.toml " + issue.readErr.Msg,
				Hint: brand.Name + " config check",
				Code: issue.readErr.Code,
				Kind: KindUsage,
			}
		case issue.decode:
			return Settings{}, &UserError{
				Msg:  "config.toml cannot be parsed: " + issue.err.Error(),
				Hint: brand.Name + " config check",
				Code: "bad_config",
				Kind: KindUsage,
			}
		default:
			return Settings{}, &UserError{
				Msg:  "config.toml cannot be read: " + issue.err.Error(),
				Hint: brand.Name + " config check",
				Code: "bad_config",
				Kind: KindUsage,
			}
		}
	}
	if !exists {
		return Settings{}, nil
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
