package client

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/iamlakshya/simstim/internal/brand"
)

// Plugin describes one discovered <brand>-<name> executable on PATH
// (decision 0066).
type Plugin struct {
	// Name is the space-separated command path (for example "foo bar" for
	// "<brand>-foo-bar" or "my-tool" for "<brand>-my_tool").
	Name string
	// Words is the split command path (for example ["foo", "bar"]).
	Words []string
	// Binary is the executable base name without any platform extension.
	Binary string
	// Path is the resolved filesystem path to the executable.
	Path string
}

// isInternalHelperBinary reports whether base names one of our own helper
// binaries, which must never be exposed or invoked as a user plugin.
func isInternalHelperBinary(base string) bool {
	return base == brand.HostBinary || base == brand.VTBinary || base == brand.LaunchBinary
}

type pluginCandidate struct {
	name     string
	words    []string
	binary   string
	path     string
	priority int
}

// DiscoverPlugins scans directories in pathEnv (in PATH order) for executables
// named <brand>-<name>, returning them sorted by Name. Internal helper
// binaries and any plugin whose first command word appears in reserved are
// ignored so a plugin can never replace a built-in command. When two
// executables map to the same plugin command, the first one on PATH wins.
func DiscoverPlugins(pathEnv, pathExt string, reserved map[string]bool) []Plugin {
	if strings.TrimSpace(pathEnv) == "" {
		return nil
	}
	prefix := brand.Name + "-"
	exts := parsePathExts(pathExt)
	seen := map[string]struct{}{}
	var out []Plugin

	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		for _, c := range discoverPluginsInDir(dir, prefix, exts, reserved) {
			if _, exists := seen[c.name]; exists {
				continue
			}
			seen[c.name] = struct{}{}
			out = append(out, Plugin{
				Name:   c.name,
				Words:  c.words,
				Binary: c.binary,
				Path:   c.path,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func discoverPluginsInDir(dir, prefix string, exts []string, reserved map[string]bool) []pluginCandidate {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var cands []pluginCandidate
	for _, de := range entries {
		entryName := de.Name()
		base, prio, ok := matchPluginEntryName(entryName, prefix, exts)
		if !ok || isInternalHelperBinary(base) {
			continue
		}
		words, ok := parsePluginWords(strings.TrimPrefix(base, prefix))
		if !ok || isReservedPluginWords(words, reserved) {
			continue
		}
		fullPath := filepath.Join(dir, entryName)
		if !isExecutablePluginFile(fullPath) {
			continue
		}
		cands = append(cands, pluginCandidate{
			name:     strings.Join(words, " "),
			words:    words,
			binary:   base,
			path:     fullPath,
			priority: prio,
		})
	}
	// Order by extension priority then entry name within a directory so
	// PATHEXT precedence is deterministic on Windows.
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].priority != cands[j].priority {
			return cands[i].priority < cands[j].priority
		}
		return cands[i].path < cands[j].path
	})
	return cands
}

// ResolvePlugin matches the longest leading non-flag sequence in args against
// discovered PATH plugins (for example ["foo", "bar", "--x"] matches
// <brand>-foo-bar before <brand>-foo). A single hyphenated token such as
// "foo-bar" also falls back to a plugin whose words join with "-".
// Reserved built-in names are never matched.
func ResolvePlugin(args []string, pathEnv, pathExt string, reserved map[string]bool) (Plugin, []string, bool) {
	if len(args) == 0 || args[0] == "" || strings.HasPrefix(args[0], "-") || reserved[args[0]] {
		return Plugin{}, nil, false
	}
	plugins := DiscoverPlugins(pathEnv, pathExt, reserved)
	return MatchPlugin(args, plugins, reserved)
}

// MatchPlugin resolves args against an already-discovered slice of plugins.
func MatchPlugin(args []string, plugins []Plugin, reserved map[string]bool) (Plugin, []string, bool) {
	if len(args) == 0 || len(plugins) == 0 || args[0] == "" || strings.HasPrefix(args[0], "-") || reserved[args[0]] {
		return Plugin{}, nil, false
	}
	byName := make(map[string]Plugin, len(plugins))
	byDash := make(map[string]Plugin, len(plugins))
	for _, p := range plugins {
		if isInternalHelperBinary(p.Binary) || isReservedPluginWords(p.Words, reserved) {
			continue
		}
		byName[p.Name] = p
		dash := strings.Join(p.Words, "-")
		if _, exists := byDash[dash]; !exists {
			byDash[dash] = p
		}
	}
	cmdLen := 0
	for cmdLen < len(args) && args[cmdLen] != "" && !strings.HasPrefix(args[cmdLen], "-") {
		cmdLen++
	}
	for k := cmdLen; k >= 1; k-- {
		key := strings.Join(args[:k], " ")
		if p, ok := byName[key]; ok {
			return p, args[k:], true
		}
	}
	if cmdLen >= 1 && strings.Contains(args[0], "-") {
		if p, ok := byDash[args[0]]; ok {
			return p, args[1:], true
		}
	}
	return Plugin{}, nil, false
}

// parsePluginWords converts the suffix after "<brand>-" into command words:
// hyphens separate subcommand words and underscores become literal hyphens
// within a word (matching kubectl plugin naming).
func parsePluginWords(suffix string) ([]string, bool) {
	if suffix == "" || strings.HasPrefix(suffix, "-") || strings.HasSuffix(suffix, "-") {
		return nil, false
	}
	parts := strings.Split(suffix, "-")
	words := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return nil, false
		}
		word := strings.ReplaceAll(part, "_", "-")
		if word == "" || strings.HasPrefix(word, "-") {
			return nil, false
		}
		for _, r := range word {
			if unicode.IsControl(r) || unicode.IsSpace(r) {
				return nil, false
			}
		}
		words = append(words, word)
	}
	return words, len(words) > 0
}

func parsePathExts(pathExt string) []string {
	if strings.TrimSpace(pathExt) == "" {
		return []string{".com", ".exe", ".bat", ".cmd"}
	}
	var exts []string
	for _, raw := range strings.Split(pathExt, ";") {
		e := strings.ToLower(strings.TrimSpace(raw))
		if e == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		if !slices.Contains(exts, e) {
			exts = append(exts, e)
		}
	}
	if len(exts) == 0 {
		return []string{".com", ".exe", ".bat", ".cmd"}
	}
	return exts
}

// isReservedPluginWords reports whether any hyphen-joined prefix of words
// matches a reserved built-in command, alias, hidden command or help topic
// (such as "ls", "ssh-config", "ssh-proxy", "mutagen-ssh", "mutagen-scp" or
// "exit-codes").
func isReservedPluginWords(words []string, reserved map[string]bool) bool {
	if len(words) == 0 || len(reserved) == 0 {
		return false
	}
	for k := 1; k <= len(words); k++ {
		if reserved[strings.Join(words[:k], "-")] {
			return true
		}
	}
	return false
}

// matchWindowsPluginName checks a filename against prefix and PATHEXT list.
// Returns the lowercased base name without extension so Windows case-insensitive
// filenames undergo the same internal-helper, prefix-strip and reserved-command
// checks as Unix filenames. Defined in platform-neutral code so tests on Linux
// can exercise Windows extension rules directly.
func matchWindowsPluginName(entryName string, exts []string) (base string, priority int, ok bool) {
	lower := strings.ToLower(entryName)
	lowerPrefix := strings.ToLower(brand.Name + "-")
	if !strings.HasPrefix(lower, lowerPrefix) {
		return "", 0, false
	}
	for i, ext := range exts {
		if strings.HasSuffix(lower, ext) && len(lower) > len(ext) {
			return lower[:len(lower)-len(ext)], i, true
		}
	}
	return "", 0, false
}
