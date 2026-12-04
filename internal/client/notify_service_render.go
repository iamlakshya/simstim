package client

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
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
	pathEnv := cfg.PathEnv
	if pathEnv == "" {
		pathEnv = cfg.Store.Getenv("PATH")
	}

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
	if pathEnv != "" {
		b.WriteString("  <key>EnvironmentVariables</key>\n  <dict>\n")
		b.WriteString("    <key>PATH</key>\n    <string>" + xmlEscape(pathEnv) + "</string>\n")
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
	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=%s laptop session notifications\n", brand.DisplayName)
	b.WriteString("After=default.target network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.Join(quoted, " "))
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=5\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return []byte(b.String()), nil
}

func systemdQuoteArg(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '%':
			b.WriteString("%%")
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
