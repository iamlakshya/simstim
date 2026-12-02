package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	tomlv2 "github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/keymap"
	"github.com/iamlakshya/simstim/internal/schema"
)

// CheckConfigRequest configures a CheckConfig run.
type CheckConfigRequest struct {
	// WorkDir is the working directory used to resolve active policy layers
	// when the configuration is valid. Empty disables repo layer detection.
	WorkDir string
	// OldKeymapNames optionally supplies extra deprecated [keymap] command names
	// (old -> replacement) merged on top of keymap.OldNames.
	OldKeymapNames map[string]string
}

// ConfigReport is the structured result of checking config.toml and hosts.toml.
type ConfigReport struct {
	OK       bool            `json:"ok"`
	Files    []CheckedFile   `json:"files"`
	Findings []ConfigFinding `json:"findings"`
	Layers   []string        `json:"layers"`
}

// CheckedFile records one configuration file inspected by CheckConfig.
type CheckedFile struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
}

// ConfigFinding is one syntax, schema or value problem reported by CheckConfig.
type ConfigFinding struct {
	Path        string   `json:"path"`
	Line        int      `json:"line,omitempty"`
	Column      int      `json:"column,omitempty"`
	Severity    string   `json:"severity"`
	Code        string   `json:"code"`
	Message     string   `json:"message"`
	Suggestions []string `json:"suggestions,omitempty"`
}

// ToSchema projects r into the public schema.ConfigCheckResult contract shared
// by the CLI and MCP adapters.
func (r ConfigReport) ToSchema() schema.ConfigCheckResult {
	files := make([]schema.ConfigFile, len(r.Files))
	for i, f := range r.Files {
		files[i] = schema.ConfigFile{Path: f.Path, Exists: f.Exists}
	}
	findings := make([]schema.ConfigFinding, len(r.Findings))
	for i, f := range r.Findings {
		findings[i] = schema.ConfigFinding{
			Path:        f.Path,
			Line:        f.Line,
			Column:      f.Column,
			Severity:    f.Severity,
			Code:        f.Code,
			Message:     f.Message,
			Suggestions: slices.Clone(f.Suggestions),
		}
	}
	layers := slices.Clone(r.Layers)
	if layers == nil {
		layers = []string{}
	}
	return schema.ConfigCheckResult{
		V:        schema.Version,
		OK:       r.OK,
		Files:    files,
		Findings: findings,
		Layers:   layers,
	}
}

type hostsCheckDoc struct {
	Default string        `toml:"default"`
	Hosts   []client.Host `toml:"host"`
}

// hostCheckContext carries cross-file state from config.toml into hosts.toml
// validation. Separating settingsKnown/checkSecrets/checkProfiles from nil maps
// ensures hosts.toml still flags unknown profiles and SSH key secrets when
// config.toml is absent or omits [secrets]/[profiles], while suppressing false
// cross-file cascades when config.toml itself failed to read or parse.
type hostCheckContext struct {
	secrets       map[string]any
	checkSecrets  bool
	profiles      map[string]client.PolicyLayer
	checkProfiles bool
	settingsKnown bool
	baseUnknown   string
	baseCls       api.ClassifierConfig
}

// CheckConfig validates config.toml and hosts.toml under e's Store with
// go-toml/v2 strict decoding and every value rule (docs/contributing/cli-spec.md 13).
func (e *Engine) CheckConfig(ctx context.Context, req CheckConfigRequest) ConfigReport {
	rep := ConfigReport{
		OK:       true,
		Files:    make([]CheckedFile, 0, 2),
		Findings: []ConfigFinding{},
		Layers:   []string{},
	}

	oldNames := mergedOldKeymapNames(req.OldKeymapNames)
	sPath := e.store.SettingsPath()
	sFile, sFindings, decodedSettings, sIns := e.checkSettingsFileDecoded(sPath, oldNames)
	rep.Files = append(rep.Files, sFile)
	rep.Findings = append(rep.Findings, sFindings...)

	settingsKnown := !sFile.Exists || decodedSettings != nil
	hctx := hostCheckContext{
		checkSecrets:  settingsKnown,
		checkProfiles: settingsKnown,
		settingsKnown: settingsKnown,
	}
	if decodedSettings != nil {
		hctx.secrets = decodedSettings.Secrets
		hctx.profiles = decodedSettings.Profiles
		hctx.baseUnknown = decodedSettings.Network.Unknown
		hctx.baseCls = client.SettingsClassifier(*decodedSettings)
	}
	hPath := e.store.HostsPath()
	hFile, hFindings, decodedHosts, hostsDecoded := e.checkHostsFileWithContext(hPath, hctx)
	rep.Files = append(rep.Files, hFile)
	rep.Findings = append(rep.Findings, hFindings...)

	if decodedSettings != nil && hostsDecoded {
		rep.Findings = append(rep.Findings, validateHostRuleUnknownHosts(sFile.Path, *decodedSettings, decodedHosts, sIns)...)
	}
	if req.WorkDir != "" {
		if rfFile, rfFindings, rfExists := checkRepoSandboxFile(req.WorkDir); rfExists {
			rep.Files = append(rep.Files, rfFile)
			rep.Findings = append(rep.Findings, rfFindings...)
		}
	}

	for _, f := range rep.Findings {
		if f.Severity == "error" {
			rep.OK = false
			break
		}
	}
	if rep.OK && req.WorkDir != "" {
		rep.Layers = e.configLayersForDir(ctx, req.WorkDir)
	}
	return rep
}

// CheckSettingsFile checks a single config.toml file and returns its file
// metadata, any findings and the decoded Settings (when decoding succeeded).
func (e *Engine) CheckSettingsFile(path string, oldKeymapNames map[string]string) (CheckedFile, []ConfigFinding, *client.Settings) {
	cf, findings, s, _ := e.checkSettingsFileDecoded(path, oldKeymapNames)
	return cf, findings, s
}

func (e *Engine) checkSettingsFileDecoded(path string, oldKeymapNames map[string]string) (CheckedFile, []ConfigFinding, *client.Settings, *client.TOMLInspection) {
	abbrev := e.store.AbbrevPath(path)
	data, exists, err := client.ReadConfigFile(path)
	if !exists {
		return CheckedFile{Path: abbrev, Exists: false}, nil, nil, nil
	}
	cf := CheckedFile{Path: abbrev, Exists: true}
	if err != nil {
		return cf, []ConfigFinding{readErrorFinding(abbrev, err)}, nil, nil
	}
	return e.checkSettingsBytes(path, abbrev, data, oldKeymapNames)
}

func (e *Engine) checkSettingsBytes(path, abbrev string, data []byte, oldKeymapNames map[string]string) (CheckedFile, []ConfigFinding, *client.Settings, *client.TOMLInspection) {
	cf := CheckedFile{Path: abbrev, Exists: true}
	var s client.Settings
	strictErr, ins, err := client.DecodeConfigStrict(path, data, &s)
	if err != nil {
		return cf, []ConfigFinding{decodeErrorFinding(abbrev, err)}, nil, nil
	}

	findings := make([]ConfigFinding, 0, len(ins.Aliases))
	findings = append(findings, aliasFindings(abbrev, ins.Aliases)...)
	findings = append(findings, strictMissingFindings(abbrev, reflect.TypeOf(s), strictErr)...)
	findings = append(findings, validateSettings(abbrev, s, ins, mergedOldKeymapNames(oldKeymapNames), e.store.ExpandTildePath)...)
	return cf, findings, &s, ins
}

// CheckHostsFile checks a single hosts.toml file against optional secrets
// decoded from config.toml.
func (e *Engine) CheckHostsFile(path string, secrets map[string]any) (CheckedFile, []ConfigFinding) {
	cf, findings, _, _ := e.checkHostsFileWithContext(path, hostCheckContext{
		secrets:      secrets,
		checkSecrets: secrets != nil,
	})
	return cf, findings
}

func (e *Engine) checkHostsFileWithContext(path string, hctx hostCheckContext) (CheckedFile, []ConfigFinding, []client.Host, bool) {
	abbrev := e.store.AbbrevPath(path)
	data, exists, err := client.ReadConfigFile(path)
	if !exists {
		return CheckedFile{Path: abbrev, Exists: false}, nil, nil, true
	}
	cf := CheckedFile{Path: abbrev, Exists: true}
	if err != nil {
		return cf, []ConfigFinding{readErrorFinding(abbrev, err)}, nil, false
	}

	var doc hostsCheckDoc
	strictErr, ins, err := client.DecodeConfigStrict(path, data, &doc)
	if err != nil {
		return cf, []ConfigFinding{decodeErrorFinding(abbrev, err)}, nil, false
	}

	findings := make([]ConfigFinding, 0, len(ins.Aliases))
	findings = append(findings, aliasFindings(abbrev, ins.Aliases)...)
	findings = append(findings, strictMissingFindings(abbrev, reflect.TypeOf(doc), strictErr)...)
	findings = append(findings, validateHosts(abbrev, doc.Hosts, hctx, ins)...)
	findings = append(findings, validateHostsDefault(abbrev, doc.Default, doc.Hosts, ins)...)
	return cf, findings, doc.Hosts, true
}

// LoadSettingsChecked reads config.toml once through e's Store and runs the
// shared settings value rules on the same bytes (decision 0066, cli-spec 13.4).
// Syntax, unreadable and alias errors keep the exact loader warning and return
// defaults; unknown keys and warnings keep the decoded settings; invalid
// setting values return defaults plus a warning naming the first error finding.
func (e *Engine) LoadSettingsChecked() (client.Settings, string) {
	path := e.store.SettingsPath()
	data, exists, err := client.ReadConfigFile(path)
	if err != nil {
		return client.DefaultSettings(), client.FormatSettingsReadWarning(err)
	}
	if !exists {
		return client.DefaultSettings(), ""
	}
	s, warn := client.DecodeSettingsChecked(path, data)
	if warn != "" {
		return s, warn
	}
	_, findings, _, _ := e.checkSettingsBytes(path, e.store.AbbrevPath(path), data, nil)
	var errs []ConfigFinding
	for _, f := range findings {
		if f.Severity != "error" || f.Code == "unknown_key" {
			continue
		}
		errs = append(errs, f)
	}
	if len(errs) == 0 {
		return s, ""
	}
	SortConfigFindings(errs)
	first := errs[0]
	msg := client.CleanLine(first.Message)
	if first.Line > 0 {
		return client.DefaultSettings(), fmt.Sprintf("config.toml has an error on line %d (%s), so its settings are not used", first.Line, msg)
	}
	return client.DefaultSettings(), fmt.Sprintf("config.toml has an error (%s), so its settings are not used", msg)
}

// SortConfigFindings sorts findings deterministically by line, column,
// severity and message.
func SortConfigFindings(fs []ConfigFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Line != fs[j].Line {
			return fs[i].Line < fs[j].Line
		}
		if fs[i].Column != fs[j].Column {
			return fs[i].Column < fs[j].Column
		}
		if fs[i].Severity != fs[j].Severity {
			return fs[i].Severity < fs[j].Severity
		}
		return fs[i].Message < fs[j].Message
	})
}

func (e *Engine) configLayersForDir(ctx context.Context, dir string) []string {
	s, err := e.store.LoadSettingsRawStrict()
	if err != nil {
		return []string{}
	}
	layers := []string{"built-in", "all"}
	lctx, cancel := context.WithTimeout(e.clientCtx(ctx), 2*time.Second)
	origin, _ := client.RepoOrigin(lctx, dir)
	cancel()
	activeProfile := s.Sandbox.Profile
	if origin != "" {
		for _, pat := range client.MatchRepoSections(origin, s.Repos) {
			layers = append(layers, "repo:"+pat)
			if rc := s.Repos[pat]; rc.Sandbox.Profile != "" {
				activeProfile = rc.Sandbox.Profile
			}
		}
	}
	if activeProfile != "" {
		layers = append(layers, "profile:"+activeProfile)
	}
	return layers
}

func mergedOldKeymapNames(extra map[string]string) map[string]string {
	out := keymap.OldNames()
	maps.Copy(out, extra)
	return out
}

func readErrorFinding(abbrev string, err error) ConfigFinding {
	var re *client.ConfigReadError
	if errors.As(err, &re) {
		return ConfigFinding{
			Path:     abbrev,
			Line:     re.Line,
			Column:   re.Column,
			Severity: "error",
			Code:     re.Code,
			Message:  strings.TrimSuffix(re.Error(), "."),
		}
	}
	return ConfigFinding{
		Path:     abbrev,
		Severity: "error",
		Code:     "unreadable",
		Message:  strings.TrimSuffix(err.Error(), "."),
	}
}

func decodeErrorFinding(abbrev string, err error) ConfigFinding {
	var re *client.ConfigReadError
	if errors.As(err, &re) {
		return readErrorFinding(abbrev, err)
	}
	var de *tomlv2.DecodeError
	if errors.As(err, &de) {
		line, col := de.Position()
		msg := strings.TrimSuffix(strings.TrimPrefix(de.Error(), "toml: "), ".")
		code := "toml_syntax"
		if strings.Contains(msg, "cannot decode TOML") || strings.Contains(msg, "cannot store ") {
			code = "wrong_type"
			if k := de.Key(); len(k) > 0 {
				msg = fmt.Sprintf("key %q has the wrong type (%s)", strings.Join(k, "."), msg)
			}
		}
		return ConfigFinding{
			Path:     abbrev,
			Line:     line,
			Column:   col,
			Severity: "error",
			Code:     code,
			Message:  msg,
		}
	}
	return ConfigFinding{
		Path:     abbrev,
		Severity: "error",
		Code:     "toml_syntax",
		Message:  strings.TrimSuffix(err.Error(), "."),
	}
}

func aliasFindings(abbrev string, aliases []client.FieldAlias) []ConfigFinding {
	out := make([]ConfigFinding, 0, len(aliases))
	for _, a := range aliases {
		scope := "at the top level"
		if a.Table != "" {
			scope = "in [" + a.Table + "]"
		}
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     a.Pos.Line,
			Column:   a.Pos.Column,
			Severity: "error",
			Code:     "bad_value",
			Message:  fmt.Sprintf("%q and %q both name %q %s", a.First, a.Second, a.Canonical, scope),
		})
	}
	return out
}

func strictMissingFindings(abbrev string, rootType reflect.Type, strictErr *tomlv2.StrictMissingError) []ConfigFinding {
	if strictErr == nil {
		return nil
	}
	var out []ConfigFinding
	for _, e := range strictErr.Errors {
		line, col := e.Position()
		key := e.Key()
		if len(key) == 0 {
			continue
		}
		tablePath := key[:len(key)-1]
		leaf := key[len(key)-1]
		known := client.KnownStructKeys(rootType, tablePath)
		sugg := suggestStrings(leaf, known)
		msg := fmt.Sprintf("unknown key %q", leaf)
		if len(tablePath) > 0 {
			msg = fmt.Sprintf("unknown key %q in [%s]", leaf, strings.Join(tablePath, "."))
		}
		out = append(out, ConfigFinding{
			Path:        abbrev,
			Line:        line,
			Column:      col,
			Severity:    "error",
			Code:        "unknown_key",
			Message:     msg,
			Suggestions: sugg,
		})
	}
	return out
}
