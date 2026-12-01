// Package review flags files and changes from a session that can run code on
// the laptop or in CI, hold hidden Unicode characters, or exceed the scan cap
// (spec 6.10, 7.1 and 21.1).
package review

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
)

//go:embed flags.toml
var flagsTOML string

// MaxScanSize is the largest file that review reads for content checks (1 MiB).
// Larger changed files are flagged by name and size without reading them.
const MaxScanSize = 1 << 20

// DefaultSentinelPrefix is the placeholder prefix injected into walled
// sessions for bound secrets; seeing it in a pulled diff flags the file
// (isolation spec 7.1).
const DefaultSentinelPrefix = brand.GatewayPlaceholderPrefix

// Git's well-known empty-tree hashes for SHA-1 and SHA-256 repositories, used
// when a review or pulled bundle has no common merge-base.
const (
	EmptyTreeSHA1   = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	EmptyTreeSHA256 = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
)

// EmptyTreeHash returns Git's empty-tree OID matching the object format of oid
// (SHA-256 for 64-character hex OIDs, SHA-1 otherwise).
func EmptyTreeHash(oid string) string {
	if len(oid) == 64 {
		return EmptyTreeSHA256
	}
	return EmptyTreeSHA1
}

func isEmptyTreeHash(ref string) bool {
	return ref == EmptyTreeSHA1 || ref == EmptyTreeSHA256
}

type ruleGroup struct {
	Category string   `toml:"category"`
	Patterns []string `toml:"patterns"`
}

type flagsConfig struct {
	Rules []ruleGroup `toml:"rule"`
}

var rulesCache struct {
	once   sync.Once
	groups []ruleGroup
	err    error
}

func rules() ([]ruleGroup, error) {
	rulesCache.once.Do(func() {
		rulesCache.groups, rulesCache.err = loadRules(flagsTOML)
	})
	return rulesCache.groups, rulesCache.err
}

func loadRules(raw string) ([]ruleGroup, error) {
	var cfg flagsConfig
	dec := toml.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("review: decode flags.toml: %w", err)
	}
	var agentPatterns []string
	for _, a := range agents.All() {
		for _, p := range a.ProjectFiles {
			low := strings.ToLower(p)
			if !slices.Contains(agentPatterns, low) {
				agentPatterns = append(agentPatterns, low)
			}
		}
	}
	for i := range cfg.Rules {
		for j, pat := range cfg.Rules[i].Patterns {
			cfg.Rules[i].Patterns[j] = strings.ToLower(pat)
		}
	}
	if len(agentPatterns) > 0 {
		cfg.Rules = append(cfg.Rules, ruleGroup{
			Category: "agent project files",
			Patterns: agentPatterns,
		})
	}
	cfg.Rules = append(cfg.Rules, ruleGroup{
		Category: "this tool",
		Patterns: []string{strings.ToLower("." + brand.Name + "/**")},
	})
	return cfg.Rules, nil
}

// Options configures content checks in ReviewGitDiffWithOptions.
type Options struct {
	// Secrets maps secret names to their values to scan added lines for
	// accidental leaks. Findings name only the secret key, never the value.
	Secrets map[string]string
	// SentinelPrefix overrides DefaultSentinelPrefix when non-empty.
	SentinelPrefix string
}

// Finding is one flagged file or issue found by review.
type Finding struct {
	Path     string // slash-separated relative path
	Category string // rule category, "hidden text", "large", or "gitmodules_cr"
	Detail   string // optional detail, such as the file's size
	HardStop bool   // true when --allow-flagged must not bypass it (CVE-2025-48384)
}

// Result is the summary of reviewing a copy or a git bundle diff.
type Result struct {
	Findings []Finding
}

// Flagged reports whether any finding was raised.
func (r Result) Flagged() bool { return len(r.Findings) > 0 }

// HardBlocked returns the first finding that cannot be bypassed, if any.
func (r Result) HardBlocked() (Finding, bool) {
	for _, f := range r.Findings {
		if f.HardStop {
			return f, true
		}
	}
	return Finding{}, false
}

// Summary formats the findings as a concise comma-separated list of paths.
func (r Result) Summary() string {
	seen := map[string]bool{}
	var parts []string
	for _, f := range r.Findings {
		label := f.Path
		if f.Detail != "" {
			label += " (" + f.Detail + ")"
		}
		if !seen[label] {
			seen[label] = true
			parts = append(parts, label)
		}
	}
	return strings.Join(parts, ", ")
}

// FlaggedCount returns the number of distinct flagged paths in Findings.
func (r Result) FlaggedCount() int {
	seen := make(map[string]bool, len(r.Findings))
	for _, f := range r.Findings {
		key := f.Path
		if key == "" {
			key = f.Category + ":" + f.Detail
		}
		seen[key] = true
	}
	return len(seen)
}

// CheckPath reports whether relPath matches a flagged path pattern from
// flags.toml, returning its category. Matching is case-insensitive so
// case-insensitive file systems cannot slip past a rule.
func CheckPath(relPath string) (category string, ok bool, err error) {
	return checkPathFrom(relPath, rules)
}

func checkPathFrom(relPath string, load func() ([]ruleGroup, error)) (category string, ok bool, err error) {
	p := normalizePath(relPath)
	if p == "" {
		return "", false, nil
	}
	grps, err := load()
	if err != nil {
		return "", false, err
	}
	low := strings.ToLower(p)
	for _, grp := range grps {
		for _, pat := range grp.Patterns {
			if matchPattern(pat, low) {
				return grp.Category, true, nil
			}
		}
	}
	return "", false, nil
}

func normalizePath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "/")
	p = path.Clean(p)
	if p == "." || p == "/" {
		return ""
	}
	return p
}

// matchPattern matches a lower-cased slash-separated path against a lower-cased
// pattern that may end with "/**" (matching a directory name and everything
// beneath it at root or nested) or match the whole path or any trailing suffix
// of path segments (so nested .envrc or package.json also match).
func matchPattern(pattern, target string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "/**"); ok {
		return target == prefix ||
			strings.HasPrefix(target, prefix+"/") ||
			strings.HasSuffix(target, "/"+prefix) ||
			strings.Contains(target, "/"+prefix+"/")
	}
	return target == pattern || strings.HasSuffix(target, "/"+pattern)
}

// ReviewGitDiff reviews every file changed between baseRef (or the empty tree
// when baseRef is empty) and headRef in repoDir. It never checks out any file
// and never reads more than MaxScanSize bytes per file.
func ReviewGitDiff(ctx context.Context, repoDir, baseRef, headRef string) (Result, error) {
	return ReviewGitDiffWithOptions(ctx, repoDir, baseRef, headRef, Options{})
}

// ReviewGitDiffWithOptions reviews every file changed between baseRef and
// headRef in repoDir, including optional secret-value and sentinel checks on
// added lines (isolation spec 7.1).
func ReviewGitDiffWithOptions(ctx context.Context, repoDir, baseRef, headRef string, opts Options) (Result, error) {
	if _, err := rules(); err != nil {
		return Result{}, err
	}
	if opts.SentinelPrefix == "" {
		opts.SentinelPrefix = DefaultSentinelPrefix
	}
	repoRoot, err := resolveRepoRoot(ctx, repoDir)
	if err != nil {
		return Result{}, err
	}
	if baseRef == "" {
		baseRef, err = resolveEmptyTreeHash(ctx, repoRoot, headRef)
		if err != nil {
			return Result{}, err
		}
	}
	out, err := gitSafeRun(ctx, repoRoot, maxGitListBytes, "diff-tree", "-r", "--no-commit-id", "--name-status", "-z", baseRef, headRef)
	if err != nil {
		return Result{}, fmt.Errorf("list changed files: %w", err)
	}
	changed := parseChangedPaths(out)
	headBlobs, err := gitBlobSizes(ctx, repoRoot, headRef, changed)
	if err != nil {
		return Result{}, err
	}
	var baseBlobs map[string]blobInfo
	if !isEmptyTreeHash(baseRef) && len(changed) > 0 {
		baseBlobs, err = gitBlobSizes(ctx, repoRoot, baseRef, changed)
		if err != nil {
			return Result{}, err
		}
	}
	var res Result
	for _, filePath := range changed {
		if err := reviewGitFile(ctx, repoRoot, baseRef, headRef, filePath, headBlobs[filePath], baseBlobs[filePath], opts, &res); err != nil {
			return res, err
		}
	}
	return res, nil
}

func parseChangedPaths(out []byte) []string {
	fields := bytes.Split(out, []byte{0})
	var changed []string
	for i := 0; i+1 < len(fields); {
		status := string(fields[i])
		if status == "" {
			i++
			continue
		}
		var filePath string
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			if i+2 >= len(fields) {
				break
			}
			filePath = string(fields[i+2])
			i += 3
		} else {
			filePath = string(fields[i+1])
			i += 2
		}
		if status == "D" || filePath == "" {
			continue
		}
		changed = append(changed, filePath)
	}
	return changed
}

func reviewGitFile(ctx context.Context, repoRoot, baseRef, headRef, filePath string, headInfo, baseInfo blobInfo, opts Options, res *Result) error {
	cat, pathFlagged, err := CheckPath(filePath)
	if err != nil {
		return err
	}
	if !headInfo.isBlob {
		if pathFlagged {
			res.Findings = append(res.Findings, Finding{Path: filePath, Category: cat})
		}
		return nil
	}
	isGitmodules := strings.EqualFold(path.Base(filePath), ".gitmodules")
	if headInfo.size > MaxScanSize {
		if pathFlagged {
			res.Findings = append(res.Findings, Finding{Path: filePath, Category: cat})
		}
		// Never bypass the CVE-2025-48384 carriage-return hard-stop on large
		// .gitmodules files: scan up to maxGitmodulesScanBytes and fail closed
		// with HardStop if the blob exceeds the scan cap.
		if isGitmodules {
			if err := reviewOversizedGitmodules(ctx, repoRoot, headRef, filePath, headInfo.size, res); err != nil {
				return err
			}
		}
		res.Findings = append(res.Findings, Finding{
			Path:     filePath,
			Category: "large",
			Detail:   formatSize(headInfo.size),
		})
		return nil
	}
	data, err := gitSafeRun(ctx, repoRoot, MaxScanSize, "cat-file", "blob", headRef+":"+filePath)
	if err != nil {
		return fmt.Errorf("read %s from bundle: %w", filePath, err)
	}
	if isGitmodules && CheckGitmodulesCR(data) {
		res.Findings = append(res.Findings, Finding{
			Path:     filePath,
			Category: "gitmodules_cr",
			Detail:   "contains carriage return (CVE-2025-48384)",
			HardStop: true,
		})
	}
	if pathFlagged {
		// For package.json, only flag when scripts changed, failed to parse, or
		// the base copy exceeded MaxScanSize and cannot be safely compared.
		if strings.EqualFold(path.Base(filePath), "package.json") {
			if err := reviewPackageJSON(ctx, repoRoot, baseRef, filePath, baseInfo, data, cat, res); err != nil {
				return err
			}
		} else {
			res.Findings = append(res.Findings, Finding{Path: filePath, Category: cat})
		}
	}
	var added []byte
	if !baseInfo.isBlob || baseInfo.size > MaxScanSize {
		added = data
	} else {
		added, err = gitAddedLines(ctx, repoRoot, baseRef, headRef, filePath)
		if err != nil {
			return fmt.Errorf("inspect added lines for %s: %w", filePath, err)
		}
	}
	if CheckHiddenText(added) {
		res.Findings = append(res.Findings, Finding{
			Path:     filePath,
			Category: "hidden text",
			Detail:   "hidden Unicode characters in added lines",
		})
	}
	checkAddedSecrets(filePath, added, opts, res)
	return nil
}

func reviewOversizedGitmodules(ctx context.Context, repoRoot, headRef, filePath string, size int64, res *Result) error {
	if size > maxGitmodulesScanBytes {
		res.Findings = append(res.Findings, Finding{
			Path:     filePath,
			Category: "gitmodules_cr",
			Detail:   fmt.Sprintf("exceeds %s carriage-return scan limit (CVE-2025-48384)", formatSize(maxGitmodulesScanBytes)),
			HardStop: true,
		})
		return nil
	}
	hasCR, cerr := gitBlobContainsCR(ctx, repoRoot, headRef, filePath)
	if errors.Is(cerr, errGitmodulesTooLarge) {
		res.Findings = append(res.Findings, Finding{
			Path:     filePath,
			Category: "gitmodules_cr",
			Detail:   fmt.Sprintf("exceeds %s carriage-return scan limit (CVE-2025-48384)", formatSize(maxGitmodulesScanBytes)),
			HardStop: true,
		})
		return nil
	}
	if cerr != nil {
		return fmt.Errorf("scan %s for carriage returns: %w", filePath, cerr)
	}
	if hasCR {
		res.Findings = append(res.Findings, Finding{
			Path:     filePath,
			Category: "gitmodules_cr",
			Detail:   "contains carriage return (CVE-2025-48384)",
			HardStop: true,
		})
	}
	return nil
}

func reviewPackageJSON(ctx context.Context, repoRoot, baseRef, filePath string, baseInfo blobInfo, newData []byte, cat string, res *Result) error {
	if baseInfo.isBlob && baseInfo.size > MaxScanSize {
		res.Findings = append(res.Findings, Finding{Path: filePath, Category: cat})
		return nil
	}
	var oldData []byte
	if baseInfo.isBlob && !isEmptyTreeHash(baseRef) {
		var err error
		oldData, err = gitSafeRun(ctx, repoRoot, MaxScanSize, "cat-file", "blob", baseRef+":"+filePath)
		if err != nil {
			return fmt.Errorf("read base %s: %w", filePath, err)
		}
	}
	if CheckPackageJSONScripts(oldData, newData) {
		res.Findings = append(res.Findings, Finding{Path: filePath, Category: cat})
	}
	return nil
}

func formatSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}
