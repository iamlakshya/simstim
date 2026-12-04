package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

// HostIdentitySnapshot captures a host's connection target and pinned SSH key
// fingerprints before an interactive confirmation prompt so callers can refuse
// to proceed if either changed while waiting for the user.
type HostIdentitySnapshot struct {
	host       client.Host
	hasPin     bool
	pinFPs     []string
	pinReadErr bool
}

// NewHostIdentitySnapshot constructs a HostIdentitySnapshot from already-read
// pin state so callers that display old fingerprints need not read the pin
// file twice.
func NewHostIdentitySnapshot(h client.Host, hasPin bool, pinFPs []string, pinReadErr bool) HostIdentitySnapshot {
	return HostIdentitySnapshot{
		host:       cloneHost(h),
		hasPin:     hasPin,
		pinFPs:     slices.Clone(pinFPs),
		pinReadErr: pinReadErr,
	}
}

// SnapshotHostIdentity records the current connection identity and pinned SSH
// key fingerprints for h under st.
func SnapshotHostIdentity(st *client.Store, h client.Host) HostIdentitySnapshot {
	if st == nil {
		st = client.DefaultStore()
	}
	snap := HostIdentitySnapshot{
		host:   cloneHost(h),
		hasPin: st.HasPin(h.Name),
	}
	if snap.hasPin {
		fps, err := st.PinnedFingerprints(h.Name)
		if err != nil {
			snap.pinReadErr = true
		} else {
			snap.pinFPs = slices.Clone(fps)
		}
	}
	return snap
}

// HostIdentityChanged reports whether after's connection identity or pinned
// SSH key fingerprints under st differ from before.
func HostIdentityChanged(before HostIdentitySnapshot, st *client.Store, after client.Host) bool {
	if st == nil {
		st = client.DefaultStore()
	}
	if !sameHostConnectionIdentity(before.host, after) {
		return true
	}
	nowHasPin := st.HasPin(after.Name)
	if before.hasPin != nowHasPin {
		return true
	}
	if !nowHasPin {
		return false
	}
	fps, err := st.PinnedFingerprints(after.Name)
	if before.pinReadErr != (err != nil) {
		return true
	}
	if err != nil {
		return false
	}
	return !slices.Equal(before.pinFPs, fps)
}

// EnsureSecretGrant enforces client.CheckSecretGrant for names on host h.
// When the refusal is solely because h is untrusted (no secret sets on_hosts)
// and secretTTY is true, it asks obs once whether to mark h trusted, checks
// that neither the host's connection target nor its pinned SSH key changed
// during confirmation, verifies the host, persists trusted = true under the
// host lock, and marks conn trusted atomically.
func (e *Engine) EnsureSecretGrant(
	ctx context.Context,
	settings client.Settings,
	h *client.Host,
	names []string,
	conn SessionConn,
	secretTTY bool,
	obs Observer,
) error {
	if len(names) == 0 {
		return nil
	}
	err := client.CheckSecretGrant(settings, *h, names)
	if err == nil {
		return nil
	}
	var ue *client.UntrustedSecretError
	if !errors.As(err, &ue) || !secretTTY {
		return err
	}
	before := SnapshotHostIdentity(e.store, *h)
	ans, perr := SafeObserver(obs).Ask(ctx, Question{
		Prompt: MustPrompt(PromptIDTrustHost),
		Text: fmt.Sprintf(
			"%s is not marked trusted. It would hold %s in memory, and its root could read it. Mark %s trusted?",
			h.Name, strings.Join(ue.Secrets, ", "), h.Name,
		),
		Need:   fmt.Sprintf("a yes to mark %s trusted for %s", client.CleanLine(h.Name), strings.Join(ue.Secrets, ", ")),
		Target: h.Name,
		Detail: map[string]any{"host": h.Name, "secrets": ue.Secrets},
	})
	if perr != nil {
		return perr
	}
	if !ans.Confirmed {
		return err
	}
	if err := e.markHostTrustedWithSnapshot(ctx, h, before, conn, obs); err != nil {
		return err
	}
	return client.CheckSecretGrant(settings, *h, names)
}

func (e *Engine) ensureSecretGrant(
	ctx context.Context,
	settings client.Settings,
	h *client.Host,
	names []string,
	conn SessionConn,
	secretTTY bool,
	obs Observer,
) error {
	return e.EnsureSecretGrant(ctx, settings, h, names, conn, secretTTY, obs)
}

func (e *Engine) markHostTrustedAfterPrompt(ctx context.Context, h *client.Host, conn SessionConn, obs Observer) error {
	return e.markHostTrustedWithSnapshot(ctx, h, SnapshotHostIdentity(e.store, *h), conn, obs)
}

func (e *Engine) markHostTrustedWithSnapshot(ctx context.Context, h *client.Host, before HostIdentitySnapshot, conn SessionConn, obs Observer) error {
	orig := before.host
	unlock, err := e.store.LockHost(ctx, orig.Name, "host set")
	if err != nil {
		return err
	}
	defer unlock()

	cur, err := e.store.FindHost(orig.Name)
	if err != nil {
		return err
	}
	if HostIdentityChanged(before, e.store, cur) {
		return &Error{
			Code:    "host_changed",
			Kind:    client.KindRefused,
			Message: fmt.Sprintf("saved host %s changed its connection target or pin after connecting; refusing to mark this connection trusted", orig.Name),
			Try:     Try{Text: "Run the command again to connect to the updated host and confirm trust."},
		}
	}
	if !cur.Trusted {
		prev := cloneHost(cur)
		if err := e.verifyHostBeforeTrust(ctx, cur, true); err != nil {
			return err
		}
		cur.Trusted = true
		if err := e.store.SaveHostIfUnchanged(ctx, &prev, cur); err != nil {
			return err
		}
		emitSayStep(obs, "host.trust_changed", cur.Name+": trusted false → true.")
	}
	*h = cur
	if tm, ok := connCap[hostTrustMarker](conn); ok {
		tm.MarkHostTrusted()
	}
	return nil
}

func sameHostConnectionIdentity(a, b client.Host) bool {
	if a.Name != b.Name || a.SSH != b.SSH || a.SSHConfig != b.SSHConfig {
		return false
	}
	if (a.Provider == nil) != (b.Provider == nil) {
		return false
	}
	if a.Provider != nil && a.Provider.Script != b.Provider.Script {
		return false
	}
	if (a.Machine == nil) != (b.Machine == nil) {
		return false
	}
	if a.Machine != nil {
		am, bm := a.Machine, b.Machine
		if am.Provider != bm.Provider || am.ID != bm.ID || am.User != bm.User ||
			am.Image != bm.Image || am.Template != bm.Template || am.Created != bm.Created ||
			am.Session != bm.Session || am.SessionID != bm.SessionID {
			return false
		}
	}
	return true
}

func (e *Engine) verifyHostBeforeTrust(ctx context.Context, h client.Host, interactive bool) error {
	dctx, cancel := context.WithTimeout(client.WithoutInstall(ctx), 30*time.Second)
	defer cancel()
	conn, err := e.dialSession(dctx, h, interactive)
	if err != nil {
		return err
	}
	conn.Close()
	return nil
}
