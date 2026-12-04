package client

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

func notifyServiceArgs(cfg NotifyServiceConfig) ([]string, error) {
	exe := strings.TrimSpace(cfg.ExePath)
	if exe == "" {
		var err error
		exe, err = os.Executable()
		if err != nil {
			return nil, fmt.Errorf("find %s binary path: %w", brand.Name, err)
		}
	}
	args := []string{exe, "events", "--follow", "--notify"}
	if cfg.MinTurnSet {
		args = append(args, "--min-turn", cfg.MinTurn.String())
	}
	if p := strings.TrimSpace(cfg.PresenceFile); p != "" {
		args = append(args, "--presence-file", p)
	}
	if t := strings.TrimSpace(cfg.Target); t != "" {
		if strings.HasPrefix(t, "-") {
			return nil, &UserError{
				Msg:  fmt.Sprintf("invalid notification target %q", CleanLine(t)),
				Hint: brand.Name + " events <host> --follow --notify --install",
				Code: "bad_address",
				Kind: KindUsage,
			}
		}
		args = append(args, t)
	}
	return args, nil
}

// RenderLaunchdPlist builds the macOS LaunchAgent plist for `events --follow --notify`.
func RenderLaunchdPlist(cfg NotifyServiceConfig) ([]byte, error) {
	args, err := notifyServiceArgs(cfg)
	if err != nil {
		return nil, err
	}
	stateDir := cfg.StateDir
	if stateDir == "" {
		stateDir = cfg.Store.StateDir()
	}
	logPath := filepath.Join(stateDir, "notify.log")
	env := notifyServiceEnv(cfg, true)

	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	writePlistString(&b, "Label", NotifyServiceLabel("darwin"))
	b.WriteString("  <key>ProgramArguments</key>\n  <array>\n")
	for _, a := range args {
		b.WriteString("    <string>" + xmlEscape(a) + "</string>\n")
	}
	b.WriteString("  </array>\n")
	b.WriteString("  <key>RunAtLoad</key>\n  <true/>\n")
	b.WriteString("  <key>KeepAlive</key>\n  <true/>\n")
	b.WriteString("  <key>ThrottleInterval</key>\n  <integer>10</integer>\n")
	writePlistString(&b, "StandardOutPath", logPath)
	writePlistString(&b, "StandardErrorPath", logPath)
	if len(env) > 0 {
		b.WriteString("  <key>EnvironmentVariables</key>\n  <dict>\n")
		for _, kv := range env {
			b.WriteString("    <key>" + xmlEscape(kv[0]) + "</key>\n    <string>" + xmlEscape(kv[1]) + "</string>\n")
		}
		b.WriteString("  </dict>\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return []byte(b.String()), nil
}

func writePlistString(b *strings.Builder, key, val string) {
	b.WriteString("  <key>" + xmlEscape(key) + "</key>\n")
	b.WriteString("  <string>" + xmlEscape(val) + "</string>\n")
}

func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

// RenderSystemdUnit builds the Linux systemd user unit for `events --follow --notify`.
func RenderSystemdUnit(cfg NotifyServiceConfig) ([]byte, error) {
	args, err := notifyServiceArgs(cfg)
	if err != nil {
		return nil, err
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = systemdQuoteArg(a)
	}
	env := notifyServiceEnv(cfg, false)
	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=%s laptop session notifications\n", brand.DisplayName)
	b.WriteString("After=default.target network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	for _, kv := range env {
		fmt.Fprintf(&b, "Environment=%s\n", systemdQuoteEnv(kv[0]+"="+kv[1]))
	}
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.Join(quoted, " "))
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=5\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return []byte(b.String()), nil
}

func notifyServiceEnv(cfg NotifyServiceConfig, fallbackDefaultPath bool) [][2]string {
	values := map[string]string{}
	if cfg.Store != nil {
		for _, kv := range cfg.Store.SubprocessEnv(nil) {
			if k, v, ok := strings.Cut(kv, "="); ok && k != "" && v != "" {
				values[k] = v
			}
		}
	}
	if cfg.StateDir != "" {
		values[brand.Env("STATE_DIR")] = cfg.StateDir
		if filepath.Base(cfg.StateDir) == brand.Name {
			values["XDG_STATE_HOME"] = filepath.Dir(cfg.StateDir)
		} else {
			delete(values, "XDG_STATE_HOME")
		}
	}
	pathEnv := cfg.PathEnv
	if pathEnv == "" {
		if cfg.Store != nil {
			pathEnv = cfg.Store.Getenv("PATH")
		} else if fallbackDefaultPath {
			pathEnv = DefaultStore().Getenv("PATH")
		}
	}
	if pathEnv != "" {
		values["PATH"] = pathEnv
	}
	if len(values) == 0 {
		return nil
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([][2]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, [2]string{k, values[k]})
	}
	return out
}

func systemdQuoteArg(s string) string {
	return systemdQuote(s, true)
}

func systemdQuoteEnv(s string) string {
	return systemdQuote(s, false)
}

func systemdQuote(s string, escapeDollar bool) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '%':
			b.WriteString("%%")
		case '$':
			if escapeDollar {
				b.WriteString("$$")
			} else {
				b.WriteByte('$')
			}
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
