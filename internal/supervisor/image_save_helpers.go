package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/decoys"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

func (s *Supervisor) finishImageSaveActive() {
	s.mu.Lock()
	s.saveActive--
	if s.saveActive == 0 && s.saveIdleCh != nil {
		close(s.saveIdleCh)
		s.saveIdleCh = nil
	}
	s.mu.Unlock()
}

func (s *Supervisor) waitActiveImageSaves(timeout time.Duration) {
	s.mu.Lock()
	s.saveClosing = true
	if s.saveActive == 0 {
		s.mu.Unlock()
		return
	}
	ch := make(chan struct{})
	s.saveIdleCh = ch
	s.mu.Unlock()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ch:
	case <-t.C:
	}
}

func (s *Supervisor) sessionStopped() bool {
	s.mu.Lock()
	stopped := s.ended || s.stopping || s.saveClosing
	s.mu.Unlock()
	if stopped {
		return true
	}
	if s.doneCh != nil {
		select {
		case <-s.doneCh:
			return true
		default:
		}
	}
	if s.link != nil {
		select {
		case <-s.link.Done():
			return true
		default:
		}
	}
	if s.ctlDone != nil {
		select {
		case <-s.ctlDone:
			return true
		default:
		}
	}
	return false
}

func stoppedDuringSaveError(targetArg string) *proto.Error {
	if targetArg == "" {
		targetArg = "<host>/<session>"
	}
	return &proto.Error{
		Code:    "sandbox_stopped",
		Message: "the session stopped during the save",
		Hint: fmt.Sprintf("Check why with `%s show %s`, restart it with `%s resume %s`, then save again.",
			brand.Name, targetArg, brand.Name, targetArg),
	}
}

func isLostSaveLinkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errSaveLinkLost) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, link.ErrLinkClosed) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "guest control channel is closed") ||
		strings.Contains(msg, "link closed")
}

func (s *Supervisor) collectSaveSecrets(clientSecrets map[string]api.Secret) (map[string]string, error) {
	out := make(map[string]string, len(clientSecrets)+4)
	for k, v := range clientSecrets {
		if k != "" && v != "" {
			out[k] = string(v)
		}
	}
	cred, needed, err := s.hostSubscriptionCredential()
	if needed && err != nil {
		clear(out)
		return nil, fmt.Errorf("read host subscription credential: %w", err)
	}
	if needed {
		defer clearBoundCredentials([]egress.BoundCredential{cred})
		name := cred.Name
		if name == "" {
			name = "SUBSCRIPTION_AUTH"
		}
		if cred.Value != "" {
			out[name] = string(cred.Value)
		}
		if cred.OAuth != nil {
			if cred.OAuth.RefreshToken != "" {
				out[name+"_REFRESH"] = string(cred.OAuth.RefreshToken)
			}
			if cred.OAuth.IDToken != "" {
				out[name+"_ID_TOKEN"] = string(cred.OAuth.IDToken)
			}
		}
	}
	return out, nil
}

func (s *Supervisor) collectSaveSentinels(ctx context.Context) (map[string]string, error) {
	out := make(map[string]string, len(s.opt.Sentinels)+4)
	for k, v := range s.opt.Sentinels {
		if k != "" && v != "" {
			out[k] = v
		}
	}
	if s.egress != nil {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		got, err := s.egress.Sentinels(sctx)
		cancel()
		if err != nil {
			clear(out)
			return nil, fmt.Errorf("query egress sentinels: %w", err)
		}
		for k, v := range got {
			if k != "" && v != "" {
				out[k] = v
			}
		}
	}
	return out, nil
}

func (s *Supervisor) collectSaveDecoys() map[string]string {
	out := maps.Clone(s.opt.DecoyValues)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.decoyTripwires) == 0 {
		return out
	}
	if out == nil {
		out = make(map[string]string, len(s.decoyTripwires)*2)
	}
	for _, tw := range s.decoyTripwires {
		base := "decoy_" + strings.TrimSpace(tw.Name)
		if base == "decoy_" {
			base = "decoy"
		}
		for i, v := range tw.Values {
			if v == "" {
				continue
			}
			key := base
			if len(tw.Values) > 1 {
				key = base + "_" + strconv.Itoa(i+1)
			}
			out[key] = v
		}
	}
	return out
}

func (s *Supervisor) collectSaveDecoyPaths(guestHome string) []string {
	out := slices.Clone(s.opt.DecoyPaths)
	home := path.Clean("/" + strings.TrimPrefix(strings.TrimSpace(guestHome), "/"))
	if rels, err := decoys.Paths(); err == nil {
		for _, rel := range rels {
			if rel == "" {
				continue
			}
			p := path.Join(home, rel)
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

func supervisorImageError(err error, targetArg string) *proto.Error {
	if err == nil {
		return nil
	}
	var pe *proto.Error
	if errors.As(err, &pe) {
		return pe
	}
	if ie, ok := image.AsError(err); ok {
		hint := ie.Hint
		if ie.Code == image.CodeSecret && targetArg != "" {
			hint = fmt.Sprintf("Remove it with `%s shell %s`, then save again.", brand.Name, targetArg)
		}
		return &proto.Error{Code: ie.Code, Message: ie.Message, Hint: hint}
	}
	return &proto.Error{Code: "image_save_failed", Message: err.Error(), Hint: "Check the session logs and try again."}
}

func extractPathDirs(env []string) []string {
	for _, kv := range env {
		if val, ok := strings.CutPrefix(kv, "PATH="); ok {
			var dirs []string
			for _, d := range strings.Split(val, ":") {
				d = strings.TrimSpace(d)
				if d == "" || d == "/opt/agents/bin" || strings.HasPrefix(d, "/opt/agents/") {
					continue
				}
				dirs = append(dirs, d)
			}
			return dirs
		}
	}
	return nil
}

func sessionLabel(m *host.Manifest, fallback string) string {
	if m != nil && strings.TrimSpace(m.Name) != "" {
		return strings.TrimSpace(m.Name)
	}
	return fallback
}

func isSafeHintName(s string) bool {
	if s == "" || s[0] == '-' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func hostPlaceholder(hostName string) string {
	h := strings.TrimSpace(hostName)
	if !isSafeHintName(h) {
		return "<host>"
	}
	return h
}

func imageSaveTargetArg(hostName, sessLabel, fallbackID string) string {
	h := hostPlaceholder(hostName)
	lbl := strings.TrimSpace(sessLabel)
	if !isSafeHintName(lbl) {
		if id := strings.TrimSpace(fallbackID); id != "" {
			lbl = id
		}
	}
	if lbl == "" || strings.HasPrefix(lbl, "-") || strings.Contains(lbl, "/") {
		lbl = "<session>"
	}
	if h == "<host>" {
		if lbl == "<session>" {
			return "<host>/<session>"
		}
		return "<host>/" + api.ShellQuote(api.CleanText(lbl, 120))
	}
	if lbl == "<session>" {
		return h + "/<session>"
	}
	return api.ShellQuote(api.CleanText(h+"/"+lbl, 200))
}
