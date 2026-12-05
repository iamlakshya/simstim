package host

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/wall"
)

// Repository sandbox file (isolation spec 6.1 step 4 and 8.5).
// A repository may commit .<name>/sandbox.toml. Because it comes from the
// repository's authors, it is untrusted:
//   - The host reads it from the host's working tree before any sandbox starts.
//   - It may only narrow the wall level, preset, unknown action, LAN setting
//     and deny list; any attempt to loosen them is ignored with a note.
//   - It may not contain [classifier], [lock], or host, profile, mount, secret
//     or SSH key settings.
//   - Its network.allow entries are proposals returned as CodeGrantQuestion
//     bound to the file's SHA-256 until matching answers arrive in NewArgs.

// applyRepoSandboxFile reads .<name>/sandbox.toml from the repository (either
// the laptop-read bytes sent for a seeded/mirrored start, or the host's
// working tree at a.Cwd — never both), applies immediate narrowing rules,
// records informational notes for ignored loosening requests, and returns
// CodeGrantQuestion when proposed network.allow entries lack matching answers
// for the file's SHA-256.
func applyRepoSandboxFile(a NewArgs) (NewArgs, []string, error) {
	// Never trust a client-supplied repo_file layer; only the host creates one
	// after validating .<name>/sandbox.toml and hash-bound grant answers.
	a.Layers = stripRepoFileLayers(a.Layers)
	if a.SeedWorkspace {
		sf, err := parseProvidedSandboxFile(a)
		if err != nil || sf == nil {
			return a, nil, err
		}
		return applySandboxFileRules(a, sf)
	}
	hostSF, err := readHostRepoSandboxFile(a.Cwd)
	if err != nil {
		return a, nil, err
	}
	if hostSF != nil {
		return applySandboxFileRules(a, hostSF)
	}
	if a.RepoSandboxFile != nil {
		sf, err := parseProvidedSandboxFile(a)
		if err != nil || sf == nil {
			return a, nil, err
		}
		return applySandboxFileRules(a, sf)
	}
	return a, nil, nil
}

func readHostRepoSandboxFile(rawCwd string) (*repoSandboxFile, error) {
	raw := strings.TrimSpace(rawCwd)
	if raw == "" || raw == "~" {
		return nil, nil
	}
	cwd := expandHome(raw)
	clean := filepath.Clean(cwd)
	hostHome, _ := os.UserHomeDir()
	if clean == "/" || (hostHome != "" && clean == filepath.Clean(hostHome)) {
		return nil, nil
	}
	if !isExistingDir(cwd) {
		return nil, nil
	}
	repo, top, err := repoOf(cwd)
	if err != nil {
		return nil, err
	}
	return readSandboxFile(repo, top)
}

func applySandboxFileRules(a NewArgs, sf *repoSandboxFile) (NewArgs, []string, error) {
	var notes []string
	a, notes = applySandboxFileWall(a, sf, notes)
	if !isNetworkWalled(a.Wall) {
		if sf.Preset != "" || sf.Unknown != "" || sf.LAN != nil || len(sf.Deny) > 0 || len(sf.Allow) > 0 {
			w := a.Wall
			if w == "" {
				w = api.LevelNone
			}
			notes = append(notes, fmt.Sprintf("%s network and preset rules apply only to walled sessions; ignored on wall %q", sf.Rel, w))
		}
		return a, notes, nil
	}
	var err error
	a, notes, err = applySandboxFileNarrowing(a, sf, notes)
	if err != nil {
		return a, nil, err
	}
	var approved []string
	if len(sf.Allow) > 0 {
		answers, matched, changed := resolveGrantAnswers(a, sf.Repo, sf.Hash, sf.Allow)
		if !matched {
			return a, nil, grantQuestionError(sf, notes, changed)
		}
		a.NetworkAllow = slices.Clone(a.NetworkAllow)
		for _, target := range sf.Allow {
			if answers[target] {
				approved = append(approved, target)
				if !slices.Contains(a.NetworkAllow, target) {
					a.NetworkAllow = append(a.NetworkAllow, target)
				}
			}
		}
	}
	a = appendRepoFileLayer(a, sf, approved)
	return a, notes, nil
}

type repoScalarCheck struct {
	key     string
	req     string
	cur     string
	reqRank int
	curRank int
	loosest string
	quote   bool
}

// narrowRepoScalar decides whether a repository sandbox file scalar (wall,
// preset, unknown or lan) narrows the current value or must be ignored with a
// note. All four keys share this single check and wording.
func narrowRepoScalar(rel string, c repoScalarCheck) (apply bool, note string) {
	if c.req == "" {
		return false, ""
	}
	val := c.req
	if c.quote {
		val = fmt.Sprintf("%q", c.req)
	}
	if c.req == c.loosest {
		cur := ""
		if c.cur != "" && c.cur != c.loosest && c.reqRank < c.curRank {
			cur = c.cur
		}
		return false, ignoredLooseningNote(rel, c.key, val, cur)
	}
	if c.reqRank < c.curRank {
		return false, ignoredLooseningNote(rel, c.key, val, c.cur)
	}
	return c.reqRank > c.curRank, ""
}

func ignoredLooseningNote(rel, key, value, current string) string {
	if current != "" {
		return fmt.Sprintf("%s asked for %s = %s (current %s); a repository file can only narrow policy, so it was ignored", rel, key, value, current)
	}
	return fmt.Sprintf("%s asked for %s = %s; a repository file can only narrow policy, so it was ignored", rel, key, value)
}

func applySandboxFileWall(a NewArgs, sf *repoSandboxFile, notes []string) (NewArgs, []string) {
	curWall := effectiveWallLevel(a.Wall)
	reqWall := effectiveWallLevel(sf.Wall)
	apply, note := narrowRepoScalar(sf.Rel, repoScalarCheck{
		key: "sandbox.wall", req: sf.Wall, cur: curWall.String(),
		reqRank: int(reqWall), curRank: int(curWall),
		loosest: api.LevelNone, quote: true,
	})
	if note != "" {
		return a, append(notes, note)
	}
	if !apply {
		return a, notes
	}
	prev := a.Wall
	if prev == "" {
		prev = api.LevelNone
	}
	a.Wall = reqWall.String()
	if a.Downgrade {
		if a.WallFloor == "" {
			a.Downgrade, a.DowngradedFrom = false, ""
		} else if fl, err := wall.ParseLevel(a.WallFloor); err == nil && reqWall >= fl {
			a.Downgrade, a.DowngradedFrom = false, ""
		}
	}
	return a, append(notes, fmt.Sprintf("%s raised wall from %s to %s", sf.Rel, prev, a.Wall))
}

func applySandboxFileNarrowing(a NewArgs, sf *repoSandboxFile, notes []string) (NewArgs, []string, error) {
	var err error
	a, notes, err = applySandboxFilePreset(a, sf, notes)
	if err != nil {
		return a, nil, err
	}
	a, notes, err = applySandboxFileUnknown(a, sf, notes)
	if err != nil {
		return a, nil, err
	}
	a, notes = applySandboxFileLAN(a, sf, notes)
	if len(sf.Deny) > 0 {
		a.NetworkDeny = slices.Clone(a.NetworkDeny)
		for _, d := range sf.Deny {
			if !slices.Contains(a.NetworkDeny, d) {
				a.NetworkDeny = append(a.NetworkDeny, d)
			}
		}
	}
	return a, notes, nil
}

func applySandboxFilePreset(a NewArgs, sf *repoSandboxFile, notes []string) (NewArgs, []string, error) {
	parsed, err := api.ParseSandboxPreset(a.Preset)
	if err != nil {
		return a, nil, UserError("preset_invalid", api.SandboxPresetMessage(a.Preset), api.SandboxPresetHint)
	}
	cur := parsed
	if cur == "" {
		cur = api.DefaultSandboxPreset
	} else {
		a.Preset = cur
	}
	apply, note := narrowRepoScalar(sf.Rel, repoScalarCheck{
		key: "sandbox.preset", req: sf.Preset, cur: cur,
		reqRank: grant.PresetStrictness(sf.Preset), curRank: grant.PresetStrictness(cur),
		loosest: "open", quote: true,
	})
	if note != "" {
		return a, append(notes, note), nil
	}
	if apply {
		a.Preset = sf.Preset
	}
	return a, notes, nil
}

func applySandboxFileUnknown(a NewArgs, sf *repoSandboxFile, notes []string) (NewArgs, []string, error) {
	parsed, err := api.ParseNetworkUnknown(a.NetworkUnknown)
	if err != nil {
		return a, nil, UserError("network_unknown_invalid", api.NetworkUnknownMessage(a.NetworkUnknown), api.NetworkUnknownHint)
	}
	cur := parsed
	if cur == "" {
		cur = api.DefaultNetworkUnknown
	} else {
		a.NetworkUnknown = cur
	}
	apply, note := narrowRepoScalar(sf.Rel, repoScalarCheck{
		key: "network.unknown", req: sf.Unknown, cur: cur,
		reqRank: grant.UnknownStrictness(sf.Unknown), curRank: grant.UnknownStrictness(cur),
		loosest: "allow", quote: true,
	})
	if note != "" {
		return a, append(notes, note), nil
	}
	if apply {
		a.NetworkUnknown = sf.Unknown
	}
	return a, notes, nil
}

func applySandboxFileLAN(a NewArgs, sf *repoSandboxFile, notes []string) (NewArgs, []string) {
	if sf.LAN == nil {
		return a, notes
	}
	cur := "true"
	if a.NetworkLAN != nil && !*a.NetworkLAN {
		cur = "false"
	}
	apply, note := narrowRepoScalar(sf.Rel, repoScalarCheck{
		key: "network.lan", req: strconv.FormatBool(*sf.LAN), cur: cur,
		reqRank: lanStrictness(sf.LAN), curRank: lanStrictness(a.NetworkLAN),
		loosest: "true",
	})
	if note != "" {
		return a, append(notes, note)
	}
	if apply || !*sf.LAN {
		f := false
		a.NetworkLAN = &f
	}
	return a, notes
}

func lanStrictness(v *bool) int {
	if v != nil && !*v {
		return 1
	}
	return 0
}

func effectiveWallLevel(w string) wall.Level {
	switch strings.ToLower(strings.TrimSpace(w)) {
	case "", api.LevelNone, "plain":
		return wall.None
	default:
		if lvl, err := wall.ParseLevel(w); err == nil {
			return lvl
		}
		return wall.None
	}
}

func isNetworkWalled(w string) bool {
	switch strings.ToLower(strings.TrimSpace(w)) {
	case api.LevelProcess, api.LevelGVisor, api.LevelMicroVM:
		return true
	default:
		return false
	}
}

func resolveGrantAnswers(a NewArgs, repo, hash string, proposals []string) (answers map[string]bool, matched, changed bool) {
	if a.GrantHash != "" {
		if a.GrantHash != hash {
			return nil, false, true
		}
		if !allProposalsAnswered(a.GrantAnswers, proposals) {
			return nil, false, false
		}
		return a.GrantAnswers, true, false
	}
	if rec, ok := a.GrantTrust[repo]; ok {
		if rec.Hash != hash {
			return nil, false, rec.Hash != ""
		}
		if !allProposalsAnswered(rec.Answers, proposals) {
			return nil, false, false
		}
		return rec.Answers, true, false
	}
	return nil, false, false
}

func allProposalsAnswered(answers map[string]bool, proposals []string) bool {
	if len(answers) == 0 {
		return false
	}
	for _, p := range proposals {
		if _, ok := answers[p]; !ok {
			return false
		}
	}
	return true
}

func grantQuestionError(sf *repoSandboxFile, notes []string, changed bool) error {
	shortHash := sf.Hash
	if len(shortHash) > 12 {
		shortHash = shortHash[:12]
	}
	msg := fmt.Sprintf("%s proposes network grants in %s (%s) and needs your answer", sf.Repo, sf.Rel, shortHash)
	if changed {
		msg = fmt.Sprintf("%s in %s changed (%s) after you answered for its proposed grants", sf.Rel, sf.Repo, shortHash)
	}
	return questionError(api.CodeGrantQuestion, msg,
		"Run in a terminal or the launcher to answer for this version of the file, or pass --allow.",
		api.GrantQuestion{
			Repo:  sf.Repo,
			File:  sf.Rel,
			Hash:  sf.Hash,
			Allow: slices.Clone(sf.Allow),
			Notes: slices.Clone(notes),
		})
}

func attachSessionNotes(info *SessionInfo, notes []string) *SessionInfo {
	if info != nil && len(notes) > 0 {
		info.Notes = append(info.Notes, notes...)
	}
	return info
}

func isExistingDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

const repoFileApprovedPrefix = "repo_file_approved:"

func stripRepoFileLayers(layers []api.Layer) []api.Layer {
	if len(layers) == 0 {
		return layers
	}
	out := make([]api.Layer, 0, len(layers))
	for _, l := range layers {
		if l.Kind != api.LayerRepoFile {
			out = append(out, l)
		}
	}
	return out
}

func appendRepoFileLayer(a NewArgs, sf *repoSandboxFile, approved []string) NewArgs {
	if len(a.Layers) == 0 {
		return a
	}
	layer := api.Layer{Kind: api.LayerRepoFile, Name: sf.Rel}
	if sf.Wall != "" || sf.Preset != "" {
		layer.Sandbox = &api.LayerSandbox{Wall: sf.Wall, Preset: sf.Preset}
	}
	var lan *bool
	if sf.LAN != nil && !*sf.LAN {
		f := false
		lan = &f
	}
	if sf.Unknown != "" || lan != nil || len(sf.Deny) > 0 {
		layer.Network = &api.LayerNetwork{
			Deny:    slices.Clone(sf.Deny),
			Unknown: sf.Unknown,
			LAN:     lan,
		}
	}
	for _, target := range approved {
		layer.Rules = append(layer.Rules, api.Rule{
			Action:    "allow",
			Door:      string(api.DoorNet),
			Target:    target,
			Layer:     api.LayerRepoFile,
			LayerName: sf.Rel,
			Source:    repoFileApprovedPrefix + sf.Hash,
		})
	}
	a.Layers = append(slices.Clone(a.Layers), layer)
	return a
}

func approvedRepoFileAllows(layers []api.Layer) map[string]bool {
	var out map[string]bool
	for _, l := range layers {
		if l.Kind != api.LayerRepoFile {
			continue
		}
		for _, r := range l.Rules {
			if r.Action == "allow" && strings.HasPrefix(r.Source, repoFileApprovedPrefix) {
				if out == nil {
					out = make(map[string]bool)
				}
				out[r.Target] = true
			}
		}
	}
	return out
}
