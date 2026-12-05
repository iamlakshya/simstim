package client

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ForwardOriginURL builds the separate-origin browser URL
// http://<id>.localhost:<localPort> for a forwarded session port.
func ForwardOriginURL(sessionID string, localPort int) (string, error) {
	id := strings.ToLower(strings.TrimSpace(sessionID))
	if !validDNSLabel(id) {
		return "", &UserError{
			Msg:  fmt.Sprintf("cannot build a localhost origin URL for session ID %q", CleanLine(sessionID)),
			Hint: fmt.Sprintf("Open http://127.0.0.1:%d in your browser instead.", localPort),
			Code: "bad_session_id",
			Kind: KindUsage,
		}
	}
	if localPort < 1 || localPort > 65535 {
		return "", &UserError{
			Msg:  fmt.Sprintf("local port %d is out of range", localPort),
			Hint: "Use a port between 1 and 65535.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	return fmt.Sprintf("http://%s.localhost:%d", id, localPort), nil
}

func validDNSLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func validateForwardedBrowserURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return &UserError{
			Msg:  fmt.Sprintf("refusing to open unexpected URL %q", CleanLine(rawURL)),
			Hint: "Pass a listening port number to ports --open.",
			Code: "bad_url",
			Kind: KindUsage,
		}
	}
	host := strings.ToLower(u.Hostname())
	label, ok := strings.CutSuffix(host, ".localhost")
	portNum, perr := strconv.Atoi(u.Port())
	if !ok || !validDNSLabel(label) || perr != nil || portNum < 1 || portNum > 65535 {
		return &UserError{
			Msg:  fmt.Sprintf("refusing to open non-localhost URL %q", CleanLine(rawURL)),
			Hint: "Pass a listening port number to ports --open.",
			Code: "bad_url",
			Kind: KindUsage,
		}
	}
	return nil
}

func browserOpenCommand(goos, rawURL string, look func(string) (string, error)) (bin string, args []string, err error) {
	if err := validateForwardedBrowserURL(rawURL); err != nil {
		return "", nil, err
	}
	if look == nil {
		look = exec.LookPath
	}
	switch goos {
	case "darwin":
		path, lerr := look("open")
		if lerr != nil {
			return "", nil, noBrowserOpenerError("open", rawURL)
		}
		return path, []string{rawURL}, nil
	case "windows":
		path, lerr := look("rundll32")
		if lerr != nil {
			return "", nil, noBrowserOpenerError("rundll32", rawURL)
		}
		return path, []string{"url.dll,FileProtocolHandler", rawURL}, nil
	default:
		path, lerr := look("xdg-open")
		if lerr != nil {
			return "", nil, noBrowserOpenerError("xdg-open", rawURL)
		}
		return path, []string{rawURL}, nil
	}
}

func noBrowserOpenerError(name, rawURL string) error {
	return &UserError{
		Msg:  fmt.Sprintf("could not find %s on PATH to open the browser", name),
		Hint: "Open " + rawURL + " in your browser.",
		Code: "no_browser",
	}
}

// OpenBrowser opens a validated http://<id>.localhost:<port> URL in this
// laptop's default browser without blocking on the browser process.
func OpenBrowser(ctx context.Context, rawURL string) error {
	bin, args, err := browserOpenCommand(runtime.GOOS, rawURL, exec.LookPath)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// Nil stdout/stderr map to os.DevNull so GUI browsers spawned by xdg-open
	// never hold a pipe open and hang cmd.Run.
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Run(); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return context.Canceled
		}
		return &UserError{
			Msg:  fmt.Sprintf("could not open %s in your browser: %v", rawURL, err),
			Hint: "Open " + rawURL + " in your browser.",
			Code: "browser_failed",
		}
	}
	return nil
}
