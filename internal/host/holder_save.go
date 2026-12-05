package host

import "errors"

// errEnding is the error of a rename or pulled update while the holder makes
// its last save.
var errEnding = errors.New("the session is ending")

// rename saves the new session name under op.lock and saveMu before
// updating h.m.Name in memory, so a delete confirmed under the old name
// always sees the saved rename (cli-spec 9.5).
func (h *Holder) rename(name string) error {
	unlock, err := lockSessionWait(h.id, renameWait)
	if err != nil {
		return err
	}
	defer unlock()
	h.saveMu.Lock()
	defer h.saveMu.Unlock()
	if h.closed {
		return errEnding
	}
	h.mu.Lock()
	cp := *h.m
	h.mu.Unlock()
	cp.Name = name
	if err := cp.Save(); err != nil {
		return err
	}
	h.mu.Lock()
	h.m.Name = name
	h.mu.Unlock()
	return nil
}

// save writes the current manifest unless the holder has made its last save.
// After that, Delete may remove the session's folder at any moment, and a late
// save would bring it back. Capturing h.m inside saveMu preserves monotonic
// state order so a delayed tick snapshot can never overwrite an exited state or
// a saved rename.
func (h *Holder) save(m *Manifest, last bool) error {
	h.saveMu.Lock()
	defer h.saveMu.Unlock()
	if h.closed {
		return nil
	}
	h.mu.Lock()
	var cp Manifest
	switch {
	case h.m != nil:
		cp = *h.m
	case m != nil:
		cp = *m
	default:
		h.mu.Unlock()
		return nil
	}
	h.mu.Unlock()
	h.closed = last
	if h.isGuest() {
		// Never write the environment (which may include exposed secrets) to
		// the guest manifest file (decision 0032).
		cp.Env = nil
		return cp.SaveTo(h.guest.manifestPath)
	}
	return cp.Save()
}
