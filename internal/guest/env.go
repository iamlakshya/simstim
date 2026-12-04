package guest

import (
	"os"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
)

const defaultAgentsBinDir = "/opt/agents/bin"

// ensureAgentsPath prepends binDir (default /opt/agents/bin) to PATH in env
// when binDir exists as a directory (isolation spec 20.4).
func ensureAgentsPath(env []string, binDir string) []string {
	if binDir == "" {
		binDir = defaultAgentsBinDir
	}
	fi, err := os.Stat(binDir)
	if err != nil || !fi.IsDir() {
		return env
	}
	cur := envLookup(env, "PATH")
	if cur == "" {
		return withEnvVar(env, "PATH", binDir+":/usr/local/bin:/usr/bin:/bin")
	}
	parts := strings.Split(cur, ":")
	if parts[0] == binDir {
		return env
	}
	out := make([]string, 0, len(parts)+1)
	out = append(out, binDir)
	for _, p := range parts {
		if p != "" && p != binDir {
			out = append(out, p)
		}
	}
	return withEnvVar(env, "PATH", strings.Join(out, ":"))
}

// applyGuestWallMeta populates the guest holder manifest's Wall and Image
// metadata so missing-program errors inside walled sessions name the session's
// image rather than "on this host", while unwalled (--wall none) sessions keep
// host wording.
func applyGuestWallMeta(m *host.Manifest, a StartReq, opts RunOptions) {
	if m == nil {
		return
	}
	wallLevel := strings.TrimSpace(a.WallLevel)
	if wallLevel == "" && !opts.WallNone {
		if opts.MicroVM {
			wallLevel = api.LevelMicroVM
		} else {
			wallLevel = api.LevelProcess
		}
	}
	if wallLevel != "" && wallLevel != api.LevelNone {
		m.Wall = &host.WallRecord{Level: wallLevel}
	}
	if img := strings.TrimSpace(a.ImageRef); img != "" {
		m.Image = &host.ManifestImage{Ref: img}
	}
}

func guestHolderEnv(sock, hookSock, manifestPath, logPath string, wallNone bool) []string {
	env := []string{
		brand.Env("GUEST_SOCKET") + "=" + sock,
		brand.Env("GUEST_HOOK_SOCKET") + "=" + hookSock,
		brand.Env("GUEST_MANIFEST") + "=" + manifestPath,
		brand.Env("GUEST_LOG") + "=" + logPath,
		brand.Env("GUEST_EVENTS_FD") + "=3",
	}
	keys := []string{"PATH", "HOME", "GORACE", "GOCOVERDIR"}
	if wallNone {
		keys = append(keys, "TMPDIR", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR")
	}
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func withEnvVar(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return append(out, prefix+val)
}

func withoutEnvVar(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// envLookupOK returns the last matching value for key in env (matching POSIX
// execve last-entry semantics) and reports whether key was present.
func envLookupOK(env []string, key string) (string, bool) {
	prefix := key + "="
	val := ""
	found := false
	for _, kv := range env {
		if rest, ok := strings.CutPrefix(kv, prefix); ok {
			val = rest
			found = true
		}
	}
	return val, found
}

func envLookup(env []string, key string) string {
	val, _ := envLookupOK(env, key)
	return val
}

func parseEnvSlice(env []string) map[string]string {
	if len(env) == 0 {
		return nil
	}
	out := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			out[k] = v
		}
	}
	return out
}

func stripSessionEnv(env []string) []string {
	hookKey := brand.Env("HOOK_SOCK") + "="
	sessKey := brand.Env("SESSION") + "="
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, hookKey) || strings.HasPrefix(kv, sessKey) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func mergeEnvSlices(base, overrides []string) []string {
	out := append([]string(nil), base...)
	for _, kv := range overrides {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		out = withEnvVar(out, k, v)
	}
	return out
}
