package sandbox

import "maps"

// ProxyEnv returns the standard loopback egress proxy variables (HTTP, HTTPS,
// ALL_PROXY in upper and lower case, NO_PROXY, NODE_USE_ENV_PROXY=1, and
// package-manager proxy keys) merged with any additional maps in order.
func ProxyEnv(proxyURL string, extras ...map[string]string) map[string]string {
	env := map[string]string{
		"HTTP_PROXY":             proxyURL,
		"HTTPS_PROXY":            proxyURL,
		"ALL_PROXY":              proxyURL,
		"http_proxy":             proxyURL,
		"https_proxy":            proxyURL,
		"all_proxy":              proxyURL,
		"NO_PROXY":               "localhost,127.0.0.1,::1",
		"no_proxy":               "localhost,127.0.0.1,::1",
		"NODE_USE_ENV_PROXY":     "1",
		"npm_config_proxy":       proxyURL,
		"npm_config_https_proxy": proxyURL,
		"CARGO_HTTP_PROXY":       proxyURL,
	}
	for _, extra := range extras {
		maps.Copy(env, extra)
	}
	return env
}
