package client

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// ResumeArgs asks a host to start a session's agent again, in the same
// session.
type ResumeArgs = api.ResumeArgs

// ResumeResult is what a resume did: the session's new row, and how its
// agent came back.
type ResumeResult = api.ResumeResult

// Resume starts the agent of a session again after it ended, with the
// agent's own resume command. The caller fetches the session's secrets
// (Session.Secrets) into a. A MemoryMax of 0 keeps the size the session
// asked for before, and MemoryAuto asks for the host's default.
func (c *Conn) Resume(ctx context.Context, a ResumeArgs) (*ResumeResult, error) {
	if !c.HasFeature("resume") {
		return nil, c.tooOldToResume()
	}
	if len(a.Secrets) > 0 {
		s, err := storeFromContext(ctx).LoadSettingsStrict()
		if err != nil {
			return nil, err
		}
		if err := CheckSecretGrant(s, c.effectiveHost(), sortedSecretKeys(a.Secrets)); err != nil {
			return nil, err
		}
	}
	var r ResumeResult
	if err := c.Call(ctx, api.OpResume, a, &r); err != nil {
		return nil, c.resumeError(err)
	}
	if err := checkSessionID(c.Host.Name, r.Session.ID); err != nil {
		return nil, err
	}
	return &r, nil
}

// resumeError is the error of a resume request: a helper that does not know
// the request is too old.
func (c *Conn) resumeError(err error) error {
	var ue *UserError
	if errors.As(err, &ue) && ue.Code == "unknown_op" {
		return c.tooOldToResume()
	}
	return err
}

// tooOldToResume is the error for a host whose helper cannot resume.
func (c *Conn) tooOldToResume() error {
	return &UserError{Msg: "the helper on " + c.Host.Name + " is too old to resume a session",
		Hint: brand.Name + " host add " + c.Host.Name + " (updates the helper)", Code: "helper_old"}
}

// ResumeSecrets picks the secrets that a resume of session s on host h
// fetches, using the default Store.
func ResumeSecrets(h Host, s Session, passed []string) ([]string, error) {
	return DefaultStore().ResumeSecrets(h, s, passed)
}

// ResumeSecrets picks the secrets that a resume of session sess on host h
// fetches under s. Those are the names that the session asks for and that h's
// own secrets in hosts.toml list, configured sandbox SSH keys for h, and the
// names that the user passed. The host's manifest names the secrets, so a host
// could ask for any of them. A name that neither lists is an error, which says
// how to pass it. So is a name that no secret could have. The error shows it
// quoted, since it comes from the host and could hold escapes for the terminal.
func (s *Store) ResumeSecrets(h Host, sess Session, passed []string) ([]string, error) {
	settings, err := s.orDefault().LoadSettingsStrict()
	if err != nil {
		return nil, err
	}
	return ResumeSecretsWithSettings(settings, h, sess, passed)
}

// ResumeSecretsWithSettings validates and selects the secrets to fetch when
// resuming session sess on host h against explicit settings.
func ResumeSecretsWithSettings(settings Settings, h Host, sess Session, passed []string) ([]string, error) {
	own := SecretNames(h, nil)
	var hostSSHKeys []string
	if h.Sandbox != nil {
		hostSSHKeys = h.Sandbox.SSHKeys
	}
	allowedSSHKeys, err := MergeSSHKeyLayers(settings.Sandbox.SSHKeys, hostSSHKeys)
	if err != nil {
		return nil, err
	}
	sessName := resumeOneLine(sess.Name)
	hostName := resumeOneLine(h.Name)
	addr, addrOK := validResumeAddr(h.Name, sess.ID)
	var names, plainNames, sshKeyNames, missing []string
	for _, n := range sess.Secrets {
		isSSHKey := slices.Contains(sess.SSHKeys, n)
		switch {
		case !secretNameRE.MatchString(n):
			hint := ""
			if addrOK {
				hint = fmt.Sprintf("Delete the session with %s rm %s, then start a new one.", brand.Name, addr)
			}
			return nil, &UserError{
				Msg:  fmt.Sprintf("%s on %s asks for a secret named %q, which is not a name", sessName, hostName, n),
				Hint: resumeHintOrLs(h.Name, hint),
				Code: "bad_secret",
				Kind: KindUsage,
			}
		case isSSHKey && (slices.Contains(allowedSSHKeys, n) || slices.Contains(passed, n)):
			names = append(names, n)
			sshKeyNames = append(sshKeyNames, n)
		case !isSSHKey && (slices.Contains(own, n) || slices.Contains(passed, n)):
			names = append(names, n)
			plainNames = append(plainNames, n)
		default:
			missing = append(missing, n)
		}
	}
	if len(missing) == 0 {
		if len(plainNames) > 0 {
			if err := CheckPlainSecretsNotSSHKeys(settings, plainNames); err != nil {
				return nil, err
			}
		}
		if len(sshKeyNames) > 0 {
			if err := ValidateSSHKeyNames(settings, sshKeyNames); err != nil {
				return nil, err
			}
		}
		if err := CheckSecretGrant(settings, h, names); err != nil {
			return nil, err
		}
		return names, nil
	}
	flags := "--secret " + strings.Join(missing, " --secret ")
	hint := ""
	if addrOK {
		hint = fmt.Sprintf("%s resume %s %s (passes them, if you trust %s with them)", brand.Name, addr, flags, hostName)
	}
	return nil, &UserError{
		Msg:  fmt.Sprintf("%s on %s asks for secrets that hosts.toml does not give %s: %s", sessName, hostName, hostName, strings.Join(missing, ", ")),
		Hint: resumeHintOrLs(h.Name, hint),
		Code: "secrets_missing",
	}
}

func resumeOneLine(s string) string {
	return api.CleanText(strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ").Replace(s), 200)
}

func validResumeAddr(host, id string) (string, bool) {
	if !ValidHostName(host) || len(id) == 0 || len(id) > 64 || strings.HasPrefix(id, "-") {
		return "", false
	}
	if strings.Trim(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != "" {
		return "", false
	}
	addr := host + "/" + id
	return addr, ShellWord(addr) == addr
}

func resumeHintOrLs(host, hint string) string {
	if hint != "" && !strings.ContainsAny(hint, "\r\n\t") && api.CleanText(hint, 4000) == hint {
		return hint
	}
	if ValidHostName(host) {
		return brand.Name + " ls " + host + " (lists sessions to check the ID)"
	}
	return brand.Name + " ls (lists sessions to check the ID)"
}
