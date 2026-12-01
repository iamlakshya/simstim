package host

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

var (
	wakeSkipMu    sync.Mutex
	wakeSkipChild = map[string]string{}
)

func registerSkipWakeChild(primaryID, childID string) func() {
	wakeSkipMu.Lock()
	wakeSkipChild[primaryID] = childID
	wakeSkipMu.Unlock()
	return func() {
		wakeSkipMu.Lock()
		if wakeSkipChild[primaryID] == childID {
			delete(wakeSkipChild, primaryID)
		}
		wakeSkipMu.Unlock()
	}
}

func skippedWakeChild(primaryID string) string {
	wakeSkipMu.Lock()
	defer wakeSkipMu.Unlock()
	return wakeSkipChild[primaryID]
}

// classifyJoinedSandboxSecrets enforces the same secret-isolation contract on
// `new --in <sandbox>` as primary sandbox creation: bound secrets, SSH keys and
// classifier judge keys never enter SpawnSocketRequest.SecretEnv as plaintext.
func classifyJoinedSandboxSecrets(
	primary *Manifest,
	a NewArgs,
	agent agents.Agent,
	known bool,
	secretNames []string,
) (bound []api.SecretBind, exposed []string, sshKeys []string, secretEnv []string, err error) {
	if !isWalled(primary) {
		return nil, nil, nil, encodeSecretEnv(a.Secrets), nil
	}
	clsKey := ""
	if primary.Wall != nil {
		clsKey = primary.Wall.ClassifierKey
	}
	bound, exposed, sshKeys, err = resolveProcessSecrets(
		agent, known, secretNames, a.SecretBinds, a.ExposedSecrets, clsKey, a.SSHKeys...,
	)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if err := checkJoinedSandboxSecrets(primary, bound, sshKeys); err != nil {
		return nil, nil, nil, nil, err
	}
	return bound, exposed, sshKeys, encodeFilteredSecretEnv(a.Secrets, exposed), nil
}

func checkJoinedSandboxSecrets(primary *Manifest, bound []api.SecretBind, sshKeys []string) error {
	var primarySSH []string
	var primaryBound []api.SecretBind
	if primary.Wall != nil {
		primarySSH = primary.Wall.SSHKeys
		primaryBound = primary.Wall.BoundSecrets
	}
	for _, k := range sshKeys {
		if !slices.Contains(primarySSH, k) {
			return UserError("bad_secret",
				fmt.Sprintf("SSH key %s is not configured on running sandbox %s", k, primary.Name),
				fmt.Sprintf("Pass --ssh-key %s when creating the primary sandbox, or stop and recreate it.", k))
		}
	}
	for _, b := range bound {
		if !primaryCoversBoundSecret(primaryBound, b) {
			return UserError("bad_secret",
				fmt.Sprintf("bound secret %s is not armed on running sandbox %s and cannot be added without restarting it", b.Name, primary.Name),
				fmt.Sprintf("Start a new sandbox with %s, or stop and recreate %s with that secret.", b.Name, primary.Name))
		}
	}
	return nil
}

func primaryCoversBoundSecret(primaryBound []api.SecretBind, want api.SecretBind) bool {
	for _, pb := range primaryBound {
		if pb.Name != want.Name {
			continue
		}
		if pb.Header != want.Header || pb.Format != want.Format || pb.Route != want.Route {
			return false
		}
		for _, h := range want.Hosts {
			if !slices.Contains(pb.Hosts, h) {
				return false
			}
		}
		return true
	}
	return false
}

func primaryHasBoundSecretName(w *WallRecord, name string) bool {
	if w == nil {
		return false
	}
	for _, b := range w.BoundSecrets {
		if b.Name == name {
			return true
		}
	}
	return false
}

func encodeFilteredSecretEnv(secrets map[string]api.Secret, allowed []string) []string {
	if len(secrets) == 0 || len(allowed) == 0 {
		return nil
	}
	names := slices.Clone(allowed)
	sort.Strings(names)
	out := make([]string, 0, len(names))
	for _, k := range names {
		if v, ok := secrets[k]; ok {
			out = append(out, k+"="+string(v))
		}
	}
	return out
}

// walledChildSecretEnv converts a child's validated resume secrets into
// SpawnSocketRequest.SecretEnv without leaking bound, SSH, classifier or
// unbound credentials into a walled guest environment.
func walledChildSecretEnv(primary, child *Manifest, secrets map[string]api.Secret) ([]string, error) {
	if len(secrets) == 0 {
		return nil, nil
	}
	if !isWalled(primary) {
		return encodeSecretEnv(secrets), nil
	}
	names := make([]string, 0, len(secrets))
	for k := range secrets {
		names = append(names, k)
	}
	sort.Strings(names)
	var childExposed []string
	if child.Wall != nil {
		childExposed = child.Wall.ExposedSecrets
	}
	var pWall *WallRecord
	if primary != nil {
		pWall = primary.Wall
	}
	var out []string
	for _, name := range names {
		isSSH := pWall != nil && slices.Contains(pWall.SSHKeys, name)
		isCls := pWall != nil && pWall.ClassifierKey != "" && pWall.ClassifierKey == name
		isBound := primaryHasBoundSecretName(pWall, name)
		if slices.Contains(childExposed, name) {
			if isSSH {
				return nil, UserError("ssh_key_kind",
					name+" is an SSH key and cannot be exposed in the sandbox environment",
					"Remove --expose "+name+"; the sandbox's SSH agent serves it without placing the key in the environment.")
			}
			if isCls {
				return nil, UserError("bad_secret",
					name+" is the egress classifier judge key and cannot be exposed in the sandbox environment",
					"Remove --expose "+name+"; the egress classifier holds it outside the sandbox.")
			}
			out = append(out, name+"="+string(secrets[name]))
			continue
		}
		if isBound || isSSH || isCls {
			// Held by the primary sandbox's egress gateway or SSH agent; never enters guest env.
			continue
		}
		return nil, UserError(
			"secret_unbound",
			name+" has no hosts, so it would enter the sandbox as a plain value",
			fmt.Sprintf("Add hosts = [\"api.example.com\"] to [secrets.%s] in config.toml, or pass --expose %s.", name, name),
		)
	}
	return out, nil
}

// primarySecretsForChildResume selects only the primary sandbox's own secrets
// from the caller's map when waking a stopped primary for a child resume, so
// child-only secrets are never forwarded to the primary and missing primary
// secrets report the primary sandbox clearly.
func primarySecretsForChildResume(primary, child *Manifest, supplied map[string]api.Secret) (map[string]api.Secret, error) {
	if primary == nil || len(primary.Secrets) == 0 {
		return nil, nil
	}
	if _, err := checkSecrets(supplied); err != nil {
		return nil, err
	}
	out := make(map[string]api.Secret, len(primary.Secrets))
	var missing []string
	for _, k := range primary.Secrets {
		if v, ok := supplied[k]; ok {
			out[k] = v
		} else {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		clear(out)
		sort.Strings(missing)
		return nil, UserError(
			"secrets_missing",
			fmt.Sprintf("sandbox %s needs its secrets before %s can wake: %s", primary.Name, child.Name, strings.Join(missing, ", ")),
			fmt.Sprintf("Resume %s first with `%s resume %s`, or pass its secrets.", primary.Name, brand.Name, primary.ID),
		)
	}
	return out, nil
}

func childNeedsEnvSecretsToWake(primary, child *Manifest) bool {
	if child == nil || len(child.Secrets) == 0 {
		return false
	}
	if !isWalled(primary) {
		return true
	}
	if child.Wall != nil && len(child.Wall.ExposedSecrets) > 0 {
		return true
	}
	for _, name := range child.Secrets {
		if primary == nil || primary.Wall == nil {
			return true
		}
		if !primaryHasBoundSecretName(primary.Wall, name) &&
			!slices.Contains(primary.Wall.SSHKeys, name) &&
			(primary.Wall.ClassifierKey == "" || primary.Wall.ClassifierKey != name) {
			return true
		}
	}
	return false
}
