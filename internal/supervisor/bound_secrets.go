package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// gatewayRoutes returns the full set of gateway routes for this session's
// egress process: the agent's built-in model gateway routes plus any custom
// destination routes required by bound secrets in the manifest. Conflicting
// route slugs never overwrite an existing route's upstream host.
func (s *Supervisor) gatewayRoutes() []egress.GatewayRouteConfig {
	agentKind, wall := s.manifestWall()
	routes := egress.DefaultGatewayRoutes(agentKind)
	routeHosts := make(map[string]string, len(routes))
	for _, r := range routes {
		if u, err := url.Parse(r.Upstream); err == nil && u.Hostname() != "" {
			routeHosts[r.Route] = strings.ToLower(u.Hostname())
		}
	}
	if wall == nil {
		return routes
	}
	for _, b := range wall.BoundSecrets {
		targets, err := host.BoundSecretRoutes(b)
		if err != nil {
			continue
		}
		for _, target := range targets {
			if _, taken := routeHosts[target.Slug]; taken {
				continue
			}
			routeHosts[target.Slug] = target.Host
			routes = append(routes, egress.GatewayRouteConfig{
				Route:    target.Slug,
				Upstream: "https://" + target.Host,
			})
		}
	}
	return routes
}

func (s *Supervisor) gatewayRouteHostMap() map[string]string {
	routes := s.gatewayRoutes()
	out := make(map[string]string, len(routes))
	for _, r := range routes {
		if u, err := url.Parse(r.Upstream); err == nil && u.Hostname() != "" {
			out[r.Route] = strings.ToLower(u.Hostname())
		}
	}
	return out
}

func (s *Supervisor) boundSecretMap() map[string]api.SecretBind {
	_, wall := s.manifestWall()
	if wall == nil || len(wall.BoundSecrets) == 0 {
		return nil
	}
	out := make(map[string]api.SecretBind, len(wall.BoundSecrets))
	for _, b := range wall.BoundSecrets {
		out[b.Name] = b
	}
	return out
}

// buildBoundCredentials validates every bound secret against the registered
// route -> upstreamHost map so no secret can ever be armed onto a route whose
// upstream host is outside that secret's Hosts list or onto a route already
// claimed by another bound secret.
func (s *Supervisor) buildBoundCredentials(
	boundMap map[string]api.SecretBind,
	names []string,
	values map[string]api.Secret,
) (creds []egress.BoundCredential, armedNames []string, exposedEnv []string, err error) {
	registered := s.gatewayRouteHostMap()
	claimedBy := map[string]string{}
	for _, name := range names {
		val, ok := values[name]
		if !ok {
			continue
		}
		b, isBound := boundMap[name]
		if !isBound {
			exposedEnv = append(exposedEnv, name+"="+string(val))
			continue
		}
		targets, rerr := host.BoundSecretRoutes(b)
		if rerr != nil {
			return nil, nil, nil, fmt.Errorf("bound secret %s: %w", b.Name, rerr)
		}
		_, sub, isSub := agents.FindSubscriptionGatewayBySecret(b.Name)
		for _, target := range targets {
			upHost, exists := registered[target.Slug]
			if !exists || upHost != target.Host || !slices.Contains(b.Hosts, upHost) {
				return nil, nil, nil, fmt.Errorf("bound secret %s route %q points to %q, not its bound host %q", b.Name, target.Slug, upHost, target.Host)
			}
			if prev, dup := claimedBy[target.Slug]; dup && prev != b.Name {
				return nil, nil, nil, fmt.Errorf("bound secrets %s and %s both claim route %q", prev, b.Name, target.Slug)
			}
			claimedBy[target.Slug] = b.Name
			if isSub && sub != nil && sub.AuthFormat == egress.AuthFormatCodexChatGPT {
				toks, perr := egress.ParseCodexAuthJSON([]byte(val))
				if perr != nil {
					return nil, nil, nil, fmt.Errorf("bound secret %s: %w", b.Name, perr)
				}
				creds = append(creds, egress.BoundCredential{
					Route:  target.Slug,
					Name:   b.Name,
					Header: b.Header,
					Format: b.Format,
					Value:  toks.AccessToken,
					OAuth: &egress.OAuthConfig{
						Format:        sub.AuthFormat,
						TokenURL:      sub.TokenURL,
						ClientID:      sub.ClientID,
						AccountHeader: sub.AccountHeader,
						AccountID:     toks.AccountID,
						RefreshToken:  toks.RefreshToken,
						IDToken:       toks.IDToken,
						ExpiresAt:     toks.ExpiresAt,
						// AuthFile intentionally empty: laptop-pushed secrets never touch host disk (decision 0032).
					},
				})
				toks.Clear()
				continue
			}
			creds = append(creds, egress.BoundCredential{
				Route:  target.Slug,
				Name:   b.Name,
				Header: b.Header,
				Format: b.Format,
				Value:  val,
			})
		}
		armedNames = append(armedNames, name)
	}
	return creds, armedNames, exposedEnv, nil
}

func clearBoundCredentials(creds []egress.BoundCredential) {
	for i := range creds {
		creds[i].Value = ""
		if creds[i].OAuth != nil {
			creds[i].OAuth.RefreshToken = ""
			creds[i].OAuth.IDToken = ""
			creds[i].OAuth = nil
		}
	}
	clear(creds)
}

// splitAndArmSecrets separates SSH keys (held in supervisor memory by
// s.sshAgent), bound HTTP secrets (sent only to the egress process in memory),
// and explicitly exposed secrets (passed to the guest holder's env).
// Every bound secret and raw SSH key copy is cleared before returning.
func (s *Supervisor) splitAndArmSecrets(want []string, received map[string]api.Secret) (exposedEnv []string, err error) {
	defer clear(received)
	sshSet := s.sshKeySet()
	boundMap := s.boundSecretMap()
	clsKey := s.classifierKeyName()
	if _, jerr := s.armClassifierJudgeKey(received); jerr != nil {
		return nil, jerr
	}
	nonSSH := make([]string, 0, len(want))
	for _, name := range want {
		if sshSet[name] {
			val, ok := received[name]
			if !ok {
				continue
			}
			if s.sshAgent == nil {
				return nil, errors.New("supervisor SSH agent store is not initialized")
			}
			fp, aerr := s.sshAgent.Arm(name, []byte(val))
			if aerr != nil {
				return nil, aerr
			}
			s.audit.Record(AuditEntry{
				Event:   "ssh_key_armed",
				Session: s.id,
				Detail:  fmt.Sprintf("key=%s fingerprint=%s", name, fp),
			})
			continue
		}
		// A classifier-only key stays strictly in egress memory unless it is
		// also bound to a gateway route or explicitly exposed.
		if clsKey != "" && name == clsKey {
			if _, isBound := boundMap[name]; !isBound && !s.isExposedSecret(name) {
				continue
			}
		}
		nonSSH = append(nonSSH, name)
	}

	creds, _, exposedEnv, err := s.buildBoundCredentials(boundMap, nonSSH, received)
	defer clearBoundCredentials(creds)
	if err != nil {
		clear(exposedEnv)
		return nil, err
	}

	if len(creds) == 0 {
		return exposedEnv, nil
	}
	if s.egress == nil {
		clear(exposedEnv)
		return nil, errors.New("egress process is not running; bound secrets cannot be armed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.egress.ArmSecrets(ctx, creds); err != nil {
		clear(exposedEnv)
		return nil, fmt.Errorf("arm bound secrets in egress: %w", err)
	}
	s.audit.Record(AuditEntry{
		Event:   "secrets_armed",
		Session: s.id,
		Detail:  fmt.Sprintf("routes=%d", len(creds)),
	})
	return exposedEnv, nil
}

// hostSubscriptionCredential loads the host user's pre-existing subscription
// login file (such as ~/.codex/auth.json) for arming on the egress gateway.
func (s *Supervisor) hostSubscriptionCredential() (egress.BoundCredential, bool, error) {
	agentKind, wall := s.manifestWall()
	if wall == nil || wall.SubscriptionAuth != "host" {
		return egress.BoundCredential{}, false, nil
	}
	agent, ok := agents.Find(agentKind)
	if !ok || agent.SubscriptionGateway == nil {
		return egress.BoundCredential{}, false, nil
	}
	sub := agent.SubscriptionGateway
	if sub.AuthFile == "" || sub.AuthFormat != egress.AuthFormatCodexChatGPT {
		return egress.BoundCredential{}, false, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return egress.BoundCredential{}, true, fmt.Errorf("locate home directory for %s: %w. Try: set HOME or configure %s", sub.AuthFile, err, sub.SecretEnv)
	}
	authPath := filepath.Join(home, filepath.FromSlash(sub.AuthFile))
	toks, err := egress.ReadCodexAuthFile(authPath)
	if err != nil {
		return egress.BoundCredential{}, true, err
	}
	defer toks.Clear()
	lockPath := filepath.Join(paths.StateDir(), "locks", sub.Route+"-auth.lock")
	return egress.BoundCredential{
		Route:  sub.Route,
		Name:   sub.SecretEnv,
		Header: "Authorization",
		Format: "Bearer {value}",
		Value:  toks.AccessToken,
		OAuth: &egress.OAuthConfig{
			Format:        sub.AuthFormat,
			TokenURL:      sub.TokenURL,
			ClientID:      sub.ClientID,
			AccountHeader: sub.AccountHeader,
			AccountID:     toks.AccountID,
			RefreshToken:  toks.RefreshToken,
			IDToken:       toks.IDToken,
			ExpiresAt:     toks.ExpiresAt,
			AuthFile:      authPath,
			LockFile:      lockPath,
		},
	}, true, nil
}

func (s *Supervisor) armHostSubscription() string {
	cred, needed, err := s.hostSubscriptionCredential()
	if !needed {
		return ""
	}
	creds := []egress.BoundCredential{cred}
	defer clearBoundCredentials(creds)
	if err != nil {
		s.log.Warn("host subscription login unavailable", "err", err)
		return fmt.Sprintf("ChatGPT sign-in could not be loaded on the host (%s). Try: run %s agents login codex <host> or configure CODEX_AUTH_JSON.", err.Error(), brand.Name)
	}
	s.rememberBoundCredential(cred)
	if s.egress == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.egress.ArmSecrets(ctx, creds); err != nil {
		s.log.Error("arm host subscription failed", "err", err)
		return fmt.Sprintf("ChatGPT sign-in could not be armed on the gateway (%s). Try: restart the session.", err.Error())
	}
	s.audit.Record(AuditEntry{
		Event:   "secrets_armed",
		Session: s.id,
		Detail:  "subscription=host route=" + cred.Route,
	})
	return ""
}

// agentBoundSecretEnv returns the bound secret name that supplies credentials
// for this session's agent ModelGateway (such as ANTHROPIC_API_KEY,
// CLAUDE_CODE_OAUTH_TOKEN or OPENAI_API_KEY), or "" to use the agent's DummyEnv.
func (s *Supervisor) agentBoundSecretEnv() string {
	agentKind, wall := s.manifestWall()
	if wall == nil || len(wall.BoundSecrets) == 0 {
		return ""
	}
	agent, ok := agents.Find(agentKind)
	if !ok || agent.ModelGateway == nil {
		return ""
	}
	gwHost := agent.ModelGateway.UpstreamHost()
	for _, b := range wall.BoundSecrets {
		if binding, matched := agents.FindSecretBinding(agent, b.Name); matched && slices.Contains(binding.Hosts, gwHost) {
			return b.Name
		}
	}
	for _, b := range wall.BoundSecrets {
		if slices.Contains(b.Hosts, gwHost) {
			return b.Name
		}
	}
	return ""
}

// subscriptionRoute returns the agent's SubscriptionGateway route slug when
// this session is configured for subscription login (host or client-pushed).
func (s *Supervisor) subscriptionRoute() string {
	agentKind, wall := s.manifestWall()
	if wall == nil || wall.SubscriptionAuth == "" {
		return ""
	}
	agent, ok := agents.Find(agentKind)
	if !ok || agent.SubscriptionGateway == nil {
		return ""
	}
	return agent.SubscriptionGateway.Route
}

// boundPlaceholders returns non-secret NAME=placeholder pairs for bound secrets
// that are not already covered by the agent's own ModelGateway env or
// SubscriptionGateway auth file.
func (s *Supervisor) boundPlaceholders(agentEnv string) []string {
	agentKind, wall := s.manifestWall()
	if wall == nil || len(wall.BoundSecrets) == 0 {
		return nil
	}
	subSecret := ""
	if wall.SubscriptionAuth != "" {
		if agent, ok := agents.Find(agentKind); ok && agent.SubscriptionGateway != nil {
			subSecret = agent.SubscriptionGateway.SecretEnv
		}
	}
	var out []string
	for _, b := range wall.BoundSecrets {
		if b.Name == "" || b.Name == agentEnv || b.Name == subSecret {
			continue
		}
		out = append(out, b.Name+"="+guest.GatewayPlaceholder(b.Name))
	}
	sort.Strings(out)
	return out
}

// handleArm installs bound credentials into the running egress process after a
// restart (or re-arm) without touching disk or entering the sandbox.
func (s *Supervisor) handleArm(w *proto.Writer, req proto.Request) {
	reply := func(v any, perr *proto.Error) {
		resp := proto.Response{ID: req.ID, OK: perr == nil, Error: perr}
		if v != nil {
			resp.Result, _ = json.Marshal(v)
		}
		_ = w.WriteJSON(proto.TResponse, resp)
	}
	if s.egress == nil && !s.hasSSHKeys() {
		reply(nil, &proto.Error{Code: "unsupported", Message: "this session has no egress gateway or SSH agent to arm", Hint: "Start the session with --wall process."})
		return
	}
	var msg host.SecretsPayload
	if err := json.Unmarshal(req.Args, &msg); err != nil {
		reply(nil, &proto.Error{Code: "bad_request", Message: "the secrets payload is not valid JSON", Hint: "Update the client."})
		return
	}
	defer clear(msg.Env)
	s.rememberSecretMap(msg.Env)

	boundMap := s.boundSecretMap()
	sshSet := s.sshKeySet()
	var names, sshNames []string
	for k := range msg.Env {
		if sshSet[k] {
			sshNames = append(sshNames, k)
			continue
		}
		if _, ok := boundMap[k]; ok {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	sort.Strings(sshNames)

	var armed []string
	sshArmed, perr := s.armSSHKeys(sshNames, msg.Env)
	if perr != nil {
		reply(nil, perr)
		return
	}
	armed = append(armed, sshArmed...)
	if jName, jerr := s.armClassifierJudgeKey(msg.Env); jerr != nil {
		reply(nil, &proto.Error{Code: "arm_failed", Message: jerr.Error(), Hint: "Retry arming the session."})
		return
	} else if jName != "" && !slices.Contains(armed, jName) {
		armed = append(armed, jName)
	}

	creds, boundArmed, _, err := s.buildBoundCredentials(boundMap, names, msg.Env)
	defer clearBoundCredentials(creds)
	if err != nil {
		reply(nil, &proto.Error{Code: "bad_secret", Message: err.Error(), Hint: "Fix colliding bound secret routes in config.toml."})
		return
	}
	if len(creds) > 0 {
		if s.egress == nil {
			reply(nil, &proto.Error{Code: "unsupported", Message: "this session has no egress gateway to arm", Hint: "Start the session with --wall process."})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.egress.ArmSecrets(ctx, creds); err != nil {
			reply(nil, &proto.Error{Code: "arm_failed", Message: err.Error(), Hint: "Retry arming the session."})
			return
		}
		s.audit.Record(AuditEntry{Event: "secrets_armed", Session: s.id, Detail: fmt.Sprintf("routes=%d", len(creds))})
		armed = append(armed, boundArmed...)
	}
	if len(armed) == 0 {
		reply(map[string]any{"armed": []string{}}, nil)
		return
	}
	sort.Strings(armed)
	s.clearArmedMissingSecrets(armed)
	_ = s.save(false)
	reply(map[string]any{"armed": armed}, nil)
}

func (s *Supervisor) armSSHKeys(names []string, env map[string]api.Secret) ([]string, *proto.Error) {
	if len(names) == 0 {
		return nil, nil
	}
	if s.sshAgent == nil {
		return nil, &proto.Error{Code: "unsupported", Message: "supervisor SSH agent store is not initialized", Hint: "Restart the session."}
	}
	armed := make([]string, 0, len(names))
	for _, k := range names {
		fp, err := s.sshAgent.Arm(k, []byte(env[k]))
		if err != nil {
			return nil, &proto.Error{Code: "bad_ssh_key", Message: err.Error(), Hint: "Check the private key command in config.toml."}
		}
		s.audit.Record(AuditEntry{Event: "ssh_key_armed", Session: s.id, Detail: fmt.Sprintf("key=%s fingerprint=%s", k, fp)})
		armed = append(armed, k)
	}
	return armed, nil
}

func (s *Supervisor) clearArmedMissingSecrets(armed []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.m.MissingSecrets) == 0 {
		return
	}
	armedSet := make(map[string]bool, len(armed))
	for _, n := range armed {
		armedSet[n] = true
	}
	kept := s.m.MissingSecrets[:0]
	for _, n := range s.m.MissingSecrets {
		if !armedSet[n] {
			kept = append(kept, n)
		}
	}
	if len(kept) == 0 {
		s.m.MissingSecrets = nil
		return
	}
	s.m.MissingSecrets = slices.Clone(kept)
}
