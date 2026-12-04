package guest

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
)

// SubscriptionGatewayURLs returns the provider base URL (such as
// http://127.0.0.1:3128/gw/chatgpt/backend-api/codex) and secondary root URL
// (such as http://127.0.0.1:3128/gw/chatgpt/backend-api) for sub.
func SubscriptionGatewayURLs(proxyURL string, sub *agents.SubscriptionGateway) (baseURL, rootURL string) {
	if sub == nil || sub.Route == "" {
		return "", ""
	}
	origin := strings.TrimRight(proxyURL, "/") + api.GatewayPathPrefix + strings.Trim(sub.Route, "/")
	baseURL = origin
	if sub.BaseURLPath != "" {
		baseURL += "/" + strings.TrimLeft(sub.BaseURLPath, "/")
	}
	rootURL = origin
	if sub.RootURLPath != "" {
		rootURL += "/" + strings.TrimLeft(sub.RootURLPath, "/")
	}
	return baseURL, rootURL
}

// CodexPlaceholderAuthJSON renders a non-secret placeholder auth.json for
// Codex's ChatGPT sign-in mode inside the sandbox (decision 0059). Every token
// is a non-secret placeholder with a far-future exp claim so Codex never tries
// to refresh directly from inside the sandbox; the egress gateway strips and
// replaces both Authorization and Chatgpt-Account-Id on the trusted side.
func CodexPlaceholderAuthJSON(now time.Time) []byte {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	b64u := func(v any) string {
		raw, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	hdr := b64u(map[string]string{"alg": "RS256", "typ": "JWT"})
	exp := now.Add(3650 * 24 * time.Hour).Unix()
	idPayload := b64u(map[string]any{
		"sub":   "user-placeholder",
		"email": "sandbox@example.invalid",
		"exp":   exp,
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct_placeholder",
			"chatgpt_plan_type":  "plus",
			"chatgpt_user_id":    "user-placeholder",
		},
	})
	accPayload := b64u(map[string]any{
		"sub": "user-placeholder",
		"exp": exp,
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct_placeholder",
			"chatgpt_plan_type":  "plus",
		},
	})
	doc := map[string]any{
		"auth_mode":      "chatgpt",
		"OPENAI_API_KEY": nil,
		"tokens": map[string]any{
			"id_token":      hdr + "." + idPayload + ".placeholder",
			"access_token":  hdr + "." + accPayload + ".placeholder",
			"refresh_token": brand.Name + "-gateway-placeholder-codex-refresh",
			"account_id":    "acct_placeholder",
		},
		"last_refresh": now.UTC().Format(time.RFC3339),
	}
	out, _ := json.MarshalIndent(doc, "", "  ")
	return append(out, '\n')
}

// WriteSubscriptionGatewayConfig writes the sandbox's local provider config
// (pointing at /gw/<route>) and non-secret placeholder auth file under homeDir
// (or the directory named by sub.ConfigEnv). Host user files are never touched.
func WriteSubscriptionGatewayConfig(
	homeDir string,
	env map[string]string,
	proxyURL string,
	agent agents.Agent,
) (configPath, authPath string, err error) {
	return writeSubscriptionGatewayConfig(homeDir, env, proxyURL, agent, false)
}

func writeSubscriptionGatewayConfig(
	homeDir string,
	env map[string]string,
	proxyURL string,
	agent agents.Agent,
	microVM bool,
) (configPath, authPath string, err error) {
	sub := agent.SubscriptionGateway
	if sub == nil || sub.ConfigFile == "" || sub.ConfigTmpl == "" {
		return "", "", nil
	}
	baseURL, rootURL := SubscriptionGatewayURLs(proxyURL, sub)
	if baseURL == "" {
		return "", "", nil
	}
	cfgTarget, err := resolveAgentConfigTarget(homeDir, env, sub.ConfigEnv, sub.ConfigFile)
	if err != nil {
		return "", "", err
	}
	rendered := strings.ReplaceAll(sub.ConfigTmpl, "{base_url}", baseURL)
	rendered = strings.ReplaceAll(rendered, "{root_url}", rootURL)
	merged, err := mergeTOMLGatewayConfig(homeDir, cfgTarget, []byte(rendered))
	if err != nil {
		return "", "", err
	}
	configPath, err = writePrivateGuestFile(homeDir, cfgTarget, merged, "subscription config", microVM)
	if err != nil {
		return "", "", err
	}
	if sub.AuthFormat == api.AuthFormatCodexChatGPT && sub.AuthFile != "" {
		authTarget, err := resolveAgentConfigTarget(homeDir, env, sub.ConfigEnv, sub.AuthFile)
		if err != nil {
			return configPath, "", err
		}
		authPath, err = writePrivateGuestFile(homeDir, authTarget, CodexPlaceholderAuthJSON(time.Now().UTC()), "placeholder auth", microVM)
		if err != nil {
			return configPath, "", err
		}
	}
	return configPath, authPath, nil
}

func resolveAgentConfigTarget(homeDir string, env map[string]string, configEnv, relFile string) (string, error) {
	target := filepath.Join(homeDir, relFile)
	if configEnv != "" {
		if override := strings.TrimSpace(env[configEnv]); override != "" {
			cleanDir, err := api.CheckGuestConfigDir(override)
			if err != nil {
				return "", fmt.Errorf("guest gateway: invalid %s: %w", configEnv, err)
			}
			target = filepath.Join(cleanDir, filepath.Base(relFile))
		}
	}
	return target, nil
}

func openPrivateGuestDirRoot(homeDir, dir string, microVM bool) (*os.Root, error) {
	if !microVM && homeDir != "" {
		cleanHome := filepath.Clean(homeDir)
		if _, err := os.Lstat(cleanHome); errors.Is(err, fs.ErrNotExist) {
			if err := paths.EnsurePrivateDir(cleanHome); err != nil {
				return nil, fmt.Errorf("create folder %s: %w", cleanHome, err)
			}
		}
	}
	var onDir func(*os.Root, string, bool) error
	if microVM {
		onDir = func(root *os.Root, segRel string, created bool) error {
			if !created {
				return nil
			}
			return chownRootDirForAgentHook(root, segRel)
		}
	}
	root, err := mkdirAllNoFollow(homeDir, dir, 0o700, onDir)
	if err != nil {
		return nil, fmt.Errorf("create folder %s: %w", dir, err)
	}
	return root, nil
}

func writePrivateGuestFile(homeDir, target string, data []byte, label string, microVM bool) (string, error) {
	dir := filepath.Clean(filepath.Dir(target))
	base := filepath.Base(target)
	if base == "." || base == ".." || strings.ContainsRune(base, filepath.Separator) {
		return "", fmt.Errorf("guest gateway: invalid %s file name %q. Try: check agent gateway config", label, target)
	}
	root, err := openPrivateGuestDirRoot(homeDir, dir, microVM)
	if err != nil {
		return "", fmt.Errorf("guest gateway: create folder for %s: %w. Try: check sandbox home permissions", target, err)
	}
	defer func() { _ = root.Close() }()
	if fi, lerr := root.Lstat(base); lerr == nil {
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return "", fmt.Errorf("guest gateway: %s %s is not a regular file. Try: remove the conflicting entry and try again", label, target)
		}
	} else if !errors.Is(lerr, fs.ErrNotExist) {
		return "", fmt.Errorf("guest gateway: stat %s %s: %w. Try: check sandbox home permissions", label, target, lerr)
	}
	if err := writeAtomicRootFileForAgent(root, base, data, 0o600, microVM); err != nil {
		return "", fmt.Errorf("guest gateway: %s %s: %w. Try: check sandbox home permissions", label, target, err)
	}
	return filepath.Join(dir, base), nil
}
