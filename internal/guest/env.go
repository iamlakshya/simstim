package guest

import (
	"maps"
	"os"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
)

// ProxyEnv returns the proxy environment variables for a walled session
// pointing at proxyURL (for example "http://127.0.0.1:3128"). It sets the
// standard upper- and lower-case proxy variables, NO_PROXY for loopback,
// NODE_USE_ENV_PROXY=1 for Node's fetch (P1.7), package-manager proxy
// variables from pkgsettings.toml (npm, cargo; pip and go read HTTP_PROXY and
// HTTPS_PROXY directly), and any extra agent ProxyEnv.
func ProxyEnv(proxyURL string, agent agents.Agent) map[string]string {
	env := map[string]string{
		"HTTP_PROXY":         proxyURL,
		"HTTPS_PROXY":        proxyURL,
		"ALL_PROXY":          proxyURL,
		"http_proxy":         proxyURL,
		"https_proxy":        proxyURL,
		"all_proxy":          proxyURL,
		"NO_PROXY":           "localhost,127.0.0.1,::1",
		"no_proxy":           "localhost,127.0.0.1,::1",
		"NODE_USE_ENV_PROXY": "1",
	}
	maps.Copy(env, packageProxyEnv(proxyURL))
	maps.Copy(env, agent.ProxyEnv)
	return env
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
