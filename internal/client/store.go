package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/hostbinaries"
)

type storeKey struct{}

// WithStore returns a copy of ctx carrying s so downstream transport and dial
// helpers (such as NewSSH, Dial and HostTransport) scope config, pins and
// state to s instead of reading process-wide XDG paths (decision 0066).
func WithStore(ctx context.Context, s *Store) context.Context {
	if s == nil {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, storeKey{}, s)
}

func explicitStoreFromContext(ctx context.Context) *Store {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(storeKey{}).(*Store)
	return s
}

func storeFromContext(ctx context.Context) *Store {
	if s := explicitStoreFromContext(ctx); s != nil {
		return s
	}
	return DefaultStore()
}

// StoreFromContext returns the Store attached to ctx via WithStore, or
// DefaultStore when none is attached.
func StoreFromContext(ctx context.Context) *Store { return storeFromContext(ctx) }

// Roots holds the explicit filesystem roots, environment lookup and clock for
// a Store (decision 0066). Unlike DefaultStore, NewStore never reads process
// environment variables or os.UserHomeDir; zero fields stay empty.
type Roots struct {
	ConfigDir  string
	CacheDir   string
	StateDir   string
	HomeDir    string
	RuntimeDir string

	// LookupEnv reads environment overrides (such as DefaultHostEnv()).
	// Nil means an empty environment so explicit Stores stay isolated from
	// process globals.
	LookupEnv func(string) (string, bool)

	// Now provides the clock for timestamps written by the Store. Nil uses
	// time.Now.
	Now func() time.Time

	// HostBinaries supplies the host helper store owned by this Store. Nil
	// lazily creates an isolated hostbinaries.NewEmbeddedStore().
	HostBinaries *hostbinaries.Store
}

// Store owns the client's on-disk config, hosts, cache and state under explicit
// Roots. Two Stores with distinct Roots can run concurrently in one process
// without touching process environment variables.
type Store struct {
	roots Roots

	clipMu   sync.Mutex
	clipMems map[string]*clipMemory

	helpersOnce sync.Once
	helpers     *hostbinaries.Store
}

// NewStore builds a Store backed strictly by roots. It cleans non-empty paths
// and never reads the process environment or home directory.
func NewStore(roots Roots) *Store {
	clean := func(p string) string {
		if p == "" {
			return ""
		}
		return filepath.Clean(p)
	}
	roots.ConfigDir = clean(roots.ConfigDir)
	roots.CacheDir = clean(roots.CacheDir)
	roots.StateDir = clean(roots.StateDir)
	roots.HomeDir = clean(roots.HomeDir)
	roots.RuntimeDir = clean(roots.RuntimeDir)
	return &Store{roots: roots}
}

// RootsFromEnv resolves the standard XDG config, cache, state and runtime roots
// from lookup and homeDir without mutating process state.
func RootsFromEnv(lookup func(string) (string, bool), homeDir string) Roots {
	get := func(key string) string {
		if lookup == nil {
			return ""
		}
		v, _ := lookup(key)
		return v
	}
	if v := get(brand.Env("HOME_DIR")); v != "" && filepath.IsAbs(v) {
		homeDir = filepath.Clean(v)
	}
	resolve := func(exactKey, envKey string, fallback ...string) string {
		if v := get(exactKey); v != "" && filepath.IsAbs(v) {
			return filepath.Clean(v)
		}
		if v := get(envKey); v != "" && filepath.IsAbs(v) {
			return filepath.Join(v, brand.Name)
		}
		parts := append([]string{homeDir}, fallback...)
		parts = append(parts, brand.Name)
		return filepath.Join(parts...)
	}
	runtimeDir := ""
	if v := get(brand.Env("RUNTIME_DIR")); v != "" && filepath.IsAbs(v) {
		runtimeDir = filepath.Clean(v)
	} else if v := get("XDG_RUNTIME_DIR"); v != "" && filepath.IsAbs(v) {
		runtimeDir = filepath.Join(v, brand.Name)
	} else {
		tmp := ""
		if runtime.GOOS == "windows" {
			if v := get("TMP"); v != "" {
				tmp = v
			} else if v := get("TEMP"); v != "" {
				tmp = v
			}
		} else {
			tmp = get("TMPDIR")
			if tmp == "" {
				tmp = "/tmp"
			}
		}
		if tmp != "" {
			runtimeDir = filepath.Join(tmp, fmt.Sprintf("%s-%d", brand.Name, os.Getuid()))
		}
	}
	return Roots{
		ConfigDir:  resolve(brand.Env("CONFIG_DIR"), "XDG_CONFIG_HOME", ".config"),
		CacheDir:   resolve(brand.Env("CACHE_DIR"), "XDG_CACHE_HOME", ".cache"),
		StateDir:   resolve(brand.Env("STATE_DIR"), "XDG_STATE_HOME", ".local", "state"),
		HomeDir:    homeDir,
		RuntimeDir: runtimeDir,
		LookupEnv:  lookup,
	}
}

// SubprocessEnv returns base with environment variables updated so a child
// invocation of this CLI reconstructs the same Store roots (ConfigDir,
// StateDir, CacheDir, RuntimeDir and HomeDir).
func (s *Store) SubprocessEnv(base []string) []string {
	roots := s.orDefault().roots
	updates := map[string]string{}
	setDir := func(exactKey, xdgKey, dir string) {
		if dir == "" {
			return
		}
		updates[exactKey] = dir
		if filepath.Base(dir) == brand.Name {
			updates[xdgKey] = filepath.Dir(dir)
		}
	}
	setDir(brand.Env("CONFIG_DIR"), "XDG_CONFIG_HOME", roots.ConfigDir)
	setDir(brand.Env("STATE_DIR"), "XDG_STATE_HOME", roots.StateDir)
	setDir(brand.Env("CACHE_DIR"), "XDG_CACHE_HOME", roots.CacheDir)
	setDir(brand.Env("RUNTIME_DIR"), "XDG_RUNTIME_DIR", roots.RuntimeDir)
	if roots.HomeDir != "" {
		updates[brand.Env("HOME_DIR")] = roots.HomeDir
		updates["HOME"] = roots.HomeDir
		if runtime.GOOS == "windows" {
			updates["USERPROFILE"] = roots.HomeDir
		}
	}
	if len(updates) == 0 {
		return append([]string(nil), base...)
	}
	out := make([]string, 0, len(base)+len(updates))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if _, replaced := updates[k]; replaced {
			continue
		}
		out = append(out, kv)
	}
	keys := make([]string, 0, len(updates))
	for k := range updates {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+updates[k])
	}
	return out
}

// StoreFromEnv builds a Store from lookup and homeDir.
func StoreFromEnv(lookup func(string) (string, bool), homeDir string) *Store {
	return NewStore(RootsFromEnv(lookup, homeDir))
}

// DefaultStore resolves a Store from the current process environment and user
// home directory. The composition root calls this once at startup; legacy
// package-level helpers delegate here so tests using t.Setenv keep working.
func DefaultStore() *Store {
	homeDir, _ := os.UserHomeDir()
	return StoreFromEnv(os.LookupEnv, homeDir)
}

func (s *Store) orDefault() *Store {
	if s != nil {
		return s
	}
	return DefaultStore()
}

// Roots returns a copy of s's resolved roots.
func (s *Store) Roots() Roots { return s.orDefault().roots }

var newDefaultHostBinaries = hostbinaries.NewEmbeddedStore

// HostBinaries returns the hostbinaries.Store owned by s. When Roots.HostBinaries
// was not provided, s lazily creates an isolated Store seeded with this build's
// embedded helpers so fetched binaries never leak across client Stores.
func (s *Store) HostBinaries() *hostbinaries.Store {
	st := s.orDefault()
	st.helpersOnce.Do(func() {
		if st.roots.HostBinaries != nil {
			st.helpers = st.roots.HostBinaries
		} else {
			st.helpers = newDefaultHostBinaries()
		}
	})
	return st.helpers
}

// ConfigDir is the Store's config directory (hosts.toml, config.toml, ssh/).
func (s *Store) ConfigDir() string { return s.orDefault().roots.ConfigDir }

// CacheDir is the Store's cache directory (SSH control sockets, caches).
func (s *Store) CacheDir() string { return s.orDefault().roots.CacheDir }

// StateDir is the Store's state directory (host locks, removal records, cache).
func (s *Store) StateDir() string { return s.orDefault().roots.StateDir }

// HomeDir is the Store's user home directory.
func (s *Store) HomeDir() string { return s.orDefault().roots.HomeDir }

// RuntimeDir is the Store's runtime directory fallback for SSH sockets.
func (s *Store) RuntimeDir() string { return s.orDefault().roots.RuntimeDir }

// HostsPath returns the path of hosts.toml under s.
func (s *Store) HostsPath() string { return filepath.Join(s.ConfigDir(), "hosts.toml") }

// SettingsPath returns the path of config.toml under s.
func (s *Store) SettingsPath() string { return filepath.Join(s.ConfigDir(), "config.toml") }

// ImagesLockPath returns the path of images.lock under s.
func (s *Store) ImagesLockPath() string { return filepath.Join(s.ConfigDir(), "images.lock") }

// HostStateDir is <StateDir>/hosts/<lower>-<hash>/, which holds the per-host
// lock, removal record, baseline and root-step undo record.
func (s *Store) HostStateDir(name string) string {
	sum := sha256.Sum256([]byte(name))
	slug := strings.ToLower(name) + "-" + hex.EncodeToString(sum[:4])
	return filepath.Join(s.StateDir(), "hosts", slug)
}

// RemovalRecordPath returns the path to a host's removal record under s.
func (s *Store) RemovalRecordPath(name string) string {
	return filepath.Join(s.HostStateDir(name), "removal.json")
}

// BaselinePath returns the path to a host's baseline snapshot under s.
func (s *Store) BaselinePath(hostName string) string {
	return filepath.Join(s.HostStateDir(hostName), "baseline.json")
}

// RootStepsPath returns the path to a host's root-step record under s.
func (s *Store) RootStepsPath(hostName string) string {
	return filepath.Join(s.HostStateDir(hostName), "root-steps.json")
}

// SessionMachineOwnerPath returns the fallback ownership file path for a
// per-session provider machine's immutable session ID under s.
func (s *Store) SessionMachineOwnerPath(hostName string) string {
	return filepath.Join(s.HostStateDir(hostName), "machine-session.txt")
}

const maxSessionMachineOwnerBytes = 4 << 10

// SaveSessionMachineOwner stores the immutable owning session ID for a
// per-session machine under its host state directory so ownership survives even
// if saving hosts.toml fails after session start.
func (s *Store) SaveSessionMachineOwner(hostName, sessionID string) error {
	id := strings.TrimSpace(sessionID)
	if hostName == "" || id == "" {
		return nil
	}
	return writePrivateAtomic(s.SessionMachineOwnerPath(hostName), []byte(id+"\n"))
}

// LoadSessionMachineOwner returns the fallback immutable session ID recorded
// for hostName, or "" if none exists or it cannot be read.
func (s *Store) LoadSessionMachineOwner(hostName string) string {
	if hostName == "" {
		return ""
	}
	b, err := readBoundedRegularFile(s.SessionMachineOwnerPath(hostName), maxSessionMachineOwnerBytes)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// DeleteSessionMachineOwner removes any fallback session-owner record for
// hostName under s.
func (s *Store) DeleteSessionMachineOwner(hostName string) error {
	if hostName == "" {
		return nil
	}
	err := os.Remove(s.SessionMachineOwnerPath(hostName))
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove session machine owner for %s: %w", hostName, err)
	}
	return nil
}

// PinPath returns the path to a host's private known_hosts file under s.
func (s *Store) PinPath(name string) (string, error) {
	if !ValidHostName(name) || strings.HasSuffix(name, ".") {
		return "", &UserError{
			Msg:  fmt.Sprintf("%q cannot name a host", name),
			Hint: "Use letters, digits, dots, dashes and underscores, and do not end with a dot.",
			Code: "bad_name",
			Kind: KindUsage,
		}
	}
	return filepath.Join(s.ConfigDir(), "ssh", "known_hosts-"+name), nil
}

// WrapperConfigPath returns the generated SSH config path for h under s.
func (s *Store) WrapperConfigPath(h Host) string {
	return filepath.Join(s.ConfigDir(), "ssh", "config-"+h.Name)
}

// DebugDir returns the debug log directory under s.
func (s *Store) DebugDir() string { return filepath.Join(s.StateDir(), "debug") }

// RuntimeCacheDir returns the laptop runtime artifact cache directory under s.
func (s *Store) RuntimeCacheDir() string { return filepath.Join(s.CacheDir(), "runtime", "sha256") }

// AbbrevPath replaces s's HomeDir prefix with "~/" using forward slashes on
// every platform (docs/contributing/cli-spec.md 13.5).
func (s *Store) AbbrevPath(path string) string {
	home := s.HomeDir()
	if home != "" {
		home = filepath.Clean(home)
		clean := filepath.Clean(path)
		if clean == home {
			return "~"
		}
		sep := string(filepath.Separator)
		if rest, ok := strings.CutPrefix(clean, home+sep); ok {
			return "~/" + filepath.ToSlash(rest)
		}
	}
	return filepath.ToSlash(path)
}

// ExpandTildePath expands a leading "~" or "~/" using s's HomeDir.
func (s *Store) ExpandTildePath(path string) string {
	p := strings.TrimSpace(path)
	if p == "" {
		return ""
	}
	home := s.HomeDir()
	if p == "~" {
		if home != "" {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// LookupEnv looks up key in s's configured environment.
func (s *Store) LookupEnv(key string) (string, bool) {
	st := s.orDefault()
	if st.roots.LookupEnv == nil {
		return "", false
	}
	return st.roots.LookupEnv(key)
}

// Getenv returns the value of key from s's configured environment, or "".
func (s *Store) Getenv(key string) string {
	v, _ := s.LookupEnv(key)
	return v
}

func (s *Store) now() time.Time {
	st := s.orDefault()
	if st.roots.Now != nil {
		return st.roots.Now()
	}
	return time.Now()
}
