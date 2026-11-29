package egress

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress/classify"
)

// JudgeKeyArgs is the payload of the live "judge.arm_key" ctl request, keeping
// the judge's API key strictly in egress process memory (decision 0032).
type JudgeKeyArgs struct {
	Name  string     `json:"name"`
	Value api.Secret `json:"value"`
}

// judgeKeyStore keeps an optional judge-only secret in memory and wipes it on
// Close or replacement.
type judgeKeyStore struct {
	mu    sync.RWMutex
	name  string
	value []byte
}

func (k *judgeKeyStore) Set(name string, val api.Secret) {
	if k == nil {
		return
	}
	k.mu.Lock()
	clear(k.value)
	k.name = strings.TrimSpace(name)
	if len(val) > 0 {
		k.value = []byte(string(val))
	} else {
		k.value = nil
	}
	k.mu.Unlock()
}

func (k *judgeKeyStore) Lookup(wantName string) (string, bool) {
	if k == nil {
		return "", false
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if len(k.value) == 0 {
		return "", false
	}
	if wantName != "" && k.name != "" && k.name != wantName {
		return "", false
	}
	return string(k.value), true
}

func (k *judgeKeyStore) RedactMap() map[string]string {
	if k == nil {
		return nil
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.name == "" || len(k.value) == 0 {
		return nil
	}
	return map[string]string{k.name: string(k.value)}
}

func (k *judgeKeyStore) Close() {
	if k == nil {
		return
	}
	k.mu.Lock()
	clear(k.value)
	k.value = nil
	k.name = ""
	k.mu.Unlock()
}

func (s *Server) buildConfiguredJudge(cfg api.ClassifierConfig, judgeTLS *tls.Config) (classify.Judge, error) {
	switch cfg.Judge {
	case "", api.ClassifierJudgeNone:
		return nil, nil
	case api.ClassifierJudgeCommand:
		return classify.NewCommandJudge(cfg.Command)
	case api.ClassifierJudgeModel:
		hc := &http.Client{
			Transport: s.judgeRoundTripper(cfg.Key, judgeTLS),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("classify: refusing redirect on judge model request")
			},
		}
		return classify.NewModelJudge(classify.ModelJudgeOptions{
			Endpoint:   cfg.Endpoint,
			Model:      cfg.Model,
			KeyFunc:    func(host string) string { return s.lookupJudgeKey(cfg.Key, host) },
			HTTPClient: hc,
		})
	default:
		return nil, errors.New("classify: unsupported judge mode")
	}
}

func (s *Server) lookupJudgeKey(keyName, endpointHost string) string {
	keyName = strings.TrimSpace(keyName)
	if v, ok := s.judgeKeys.Lookup(keyName); ok {
		return v
	}
	if s.Secrets != nil {
		if keyName != "" {
			if v, ok := s.Secrets.LookupByName(keyName); ok {
				return v
			}
			return ""
		}
		if s.Gateway != nil && endpointHost != "" {
			if slug, ok := s.Gateway.RouteForHost(endpointHost); ok {
				if rc, ok := s.Secrets.lookupResolved(slug); ok {
					return rc.rawValue
				}
			}
		}
	}
	return ""
}

// shouldRouteJudgeViaGateway reports whether a judge request to gateway route
// slug should pass through the session's model gateway. It returns true only
// when the route has an armed session credential AND either no separate
// classifier.key is configured or the armed credential is that same secret.
// When a dedicated classifier.key is armed in judgeKeys or the route is unarmed
// (for example in a shell or cross-provider session), the judge dials directly
// via safeRemote so its dedicated key header is preserved.
func (s *Server) shouldRouteJudgeViaGateway(slug, keyName string) bool {
	if s.Secrets == nil {
		return false
	}
	rc, armed := s.Secrets.lookupResolved(slug)
	if !armed {
		return false
	}
	keyName = strings.TrimSpace(keyName)
	if _, hasDedicated := s.judgeKeys.Lookup(keyName); hasDedicated {
		return false
	}
	if keyName != "" && rc.name != keyName {
		return false
	}
	return true
}

// judgeRoundTripper routes judge model API calls through the session's model
// gateway whenever the endpoint matches an armed gateway route sharing the same
// credential (so the gateway owns ModelGuard, SafeDialer and token accounting).
// Loopback endpoints (such as local Ollama) use direct HTTP; other HTTPS
// endpoints and dedicated-key calls dial through SafeDialer over verified TLS 1.2+.
func (s *Server) judgeRoundTripper(keyName string, tlsOverride *tls.Config) http.RoundTripper {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if tlsOverride != nil {
		tlsCfg = tlsOverride.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		tlsCfg.InsecureSkipVerify = false
	}
	directLoopback := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: tlsCfg,
	}
	safeRemote := &http.Transport{
		DialContext:     s.Dialer.DialContext,
		Proxy:           nil,
		TLSClientConfig: tlsCfg,
	}
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		host := strings.ToLower(req.URL.Hostname())
		if api.IsLoopbackHost(host) {
			return directLoopback.RoundTrip(req)
		}
		if s.Gateway != nil {
			if slug, ok := s.Gateway.RouteForHost(host); ok && s.shouldRouteJudgeViaGateway(slug, keyName) {
				return roundTripViaGateway(s.Gateway, slug, req)
			}
		}
		return safeRemote.RoundTrip(req)
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func roundTripViaGateway(gw *Gateway, slug string, req *http.Request) (*http.Response, error) {
	var bodyBytes []byte
	if req.Body != nil {
		var err error
		bodyBytes, err = io.ReadAll(io.LimitReader(req.Body, 1<<20))
		_ = req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("egress judge: read request body: %w", err)
		}
	}
	path := req.URL.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	gwURL := &url.URL{
		Scheme:   "http",
		Host:     "127.0.0.1",
		Path:     GatewayPathPrefix + slug + path,
		RawQuery: req.URL.RawQuery,
	}
	gwReq, err := http.NewRequestWithContext(req.Context(), req.Method, gwURL.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("egress judge: build gateway request: %w", err)
	}
	gwReq.Header = req.Header.Clone()
	// Strip caller auth headers so the gateway always injects its bound key.
	gwReq.Header.Del("Authorization")
	gwReq.Header.Del("X-Api-Key")

	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, gwReq)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}
