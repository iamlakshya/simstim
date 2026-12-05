package host

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// A holder serves two sockets (spec 10.4):
//
//   - The session socket, paths.Socket, with the whole holder protocol: the
//     bridge, the pick menu and the user's own programs attach, type, stop
//     and ask there. With a systemd user manager, each session runs in a unit
//     of its own under the sessions' slice. A peer in any unit or scope of
//     that slice, or one whose cgroup the holder cannot read, then gets only
//     hello and ping, and forbidden for the rest. It takes no hook events.
//   - The hook socket, paths.HookSocket, which the agent's environment names.
//     It accepts only the role hook and the op hook. With the peer check, a
//     peer in another session's unit or a git scope, or one whose cgroup the
//     holder cannot read, gets forbidden there too.
//
// Without a systemd user manager, sessions have no unit, and the holder
// cannot tell a session's program from another of the user's. It keeps the
// role check alone, and the doctor reports the session sockets as weak.
//
// The check holds a session's own processes only. A program that leaves the
// sessions' slice, with systemd-run --user or by writing its pid to a
// cgroup.procs file that the user owns, passes it. Only a wall closes that.

// roleHook is the role that an agent's hook gives in its hello.
const roleHook = "hook"

// access is what one connection to a holder may do. Its zero value allows
// nothing: only accessOf gives more.
type access uint8

const (
	// accessNone allows nothing.
	accessNone access = iota
	// accessFull allows every frame and request but hook.
	accessFull
	// accessPing allows hello and ping only: a peer inside a session.
	accessPing
	// accessHook allows the op hook only: the hook socket.
	accessHook
)

// The refusals, each with the error code forbidden.
var (
	errInside = &proto.Error{Code: "forbidden",
		Message: "a program inside a session cannot attach to, type into or stop a session",
		Hint:    "Run it from outside every session, such as from the client on your laptop."}
	errHookOnly = &proto.Error{Code: "forbidden",
		Message: "the hook socket accepts only hook events",
		Hint:    "Send other requests to the session's own socket, from outside every session."}
	errOtherHook = &proto.Error{Code: "forbidden",
		Message: "a hook can reach only its own session",
		Hint:    "Run the hook from the session's own agent."}
	errNoHooksHere = &proto.Error{Code: "forbidden",
		Message: "the session socket takes no hook events",
		Hint:    "Send hook events to the hook socket that the agent's environment names."}
)

// fullPeer reports whether the peer of conn, on the session socket, may do
// everything: always without the peer check for legacy holders, otherwise when
// it runs outside every session. For a host-namespace guest-mode holder on
// Linux (or whenever peerCheck is active), only the session's guest init
// process (by PID, UID, live pidfd, and unit when peerCheck is active) gets
// full access: it never fails open to other peers.
func (h *Holder) fullPeer(conn net.Conn) bool {
	if h.guest != nil && h.guest.hostPeerCheck {
		if !selfCgroupRequired && !h.peerCheck {
			return true
		}
		return peerIsInit(h.peerUnitID(), conn, h.guest.initPin, h.peerCheck)
	}
	return !h.peerCheck || h.placeOf(conn) == placeOutside
}

// accessOf decides what a connection may do, from the socket it came to and
// the role in its hello. When fullKnown is true on the session socket, isFull
// carries the result of an earlier fullPeer check so peer placement runs once.
// A refusal comes back as an error to send before the connection closes.
func (h *Holder) accessOf(conn net.Conn, hookSock bool, role string, fullKnown, isFull bool) (access, *proto.Error) {
	if !hookSock {
		if !fullKnown {
			isFull = h.fullPeer(conn)
		}
		if isFull {
			return accessFull, nil
		}
		return accessPing, nil
	}
	if role != roleHook {
		return accessNone, errHookOnly
	}
	// The session's own unit (placeOwn) and a program outside every session
	// (placeOutside) may send hook events. A program outside could do more
	// on the session socket. Another session's unit, a git scope or a peer
	// that cannot be read (placeInside) may not.
	if h.peerCheck && h.placeOf(conn) == placeInside {
		return accessNone, errOtherHook
	}
	return accessHook, nil
}

// serveLimited answers one frame from a connection without full access. A
// ping gets its pong, and on the hook socket the op hook is served. Any
// other frame gets forbidden, and the connection then closes: it returns
// false.
func (h *Holder) serveLimited(c *hclient, f proto.Frame) bool {
	refusal := errInside
	if c.access == accessHook {
		refusal = errHookOnly
	}
	switch f.Type {
	case proto.TPing:
		if c.access == accessPing {
			_ = c.w.Write(proto.TPong, f.Payload)
			return true
		}
	case proto.TRequest:
		var req proto.Request
		if json.Unmarshal(f.Payload, &req) != nil {
			return false
		}
		if req.Op == "hook" && c.access == accessHook {
			h.request(c, req)
			return false
		}
		h.log.Warn("refused a request", "op", req.Op, "hook_socket", c.access == accessHook)
		_ = c.w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: refusal})
		return false
	default:
		// Every other frame is refused below.
	}
	h.log.Warn("refused a frame", "type", int(f.Type), "hook_socket", c.access == accessHook)
	_ = c.w.WriteJSON(proto.TError, refusal)
	return false
}

func (h *Holder) closeInitPin() {
	if h.guest != nil && h.guest.initPin != nil {
		h.guest.initPin.close()
	}
}

func (h *Holder) preparePeerCheck() (bool, error) {
	if !h.isGuest() {
		return inOwnUnit(h.id), nil
	}
	if !h.guest.hostPeerCheck {
		return false, nil
	}
	peerCheck, err := verifyHostGuestPlacement(h.peerUnitID(), h.guest.requireUnit)
	if err != nil {
		return false, err
	}
	if !selfCgroupRequired && !peerCheck {
		return false, nil
	}
	if h.guest.initPin == nil {
		pin, err := openInitPin(h.guest.initPID)
		if err != nil {
			return false, err
		}
		h.guest.initPin = pin
	}
	if !h.guest.initPin.alive() {
		return false, fmt.Errorf("guest init process %d is no longer running. Try: start a new session", h.guest.initPID)
	}
	return peerCheck, nil
}

// listen opens the session socket and the hook socket, each 0600 in a 0700
// folder, and turns the peer check on when the holder runs in the unit that
// launchHolder started for it.
func (h *Holder) listen() (retErr error) {
	defer func() {
		if retErr != nil {
			h.closeInitPin()
		}
	}()
	peerCheck, err := h.preparePeerCheck()
	if err != nil {
		return err
	}
	sock, hook := h.socketPath(), h.hookSocketPath()
	if h.guest != nil && h.guest.holderUID > 0 {
		if err := paths.EnsurePrivateDir(filepath.Dir(sock)); err != nil {
			return err
		}
		if err := os.Chown(filepath.Dir(sock), h.guest.holderUID, h.guest.holderGID); err != nil {
			return fmt.Errorf("chown holder socket dir: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(hook), 0o750); err != nil {
			return fmt.Errorf("create hook dir: %w", err)
		}
		hookGID := h.guest.hookGID
		if hookGID <= 0 {
			hookGID = h.guest.agentGID
		}
		if err := os.Chown(filepath.Dir(hook), h.guest.holderUID, hookGID); err != nil {
			return fmt.Errorf("chown hook dir: %w", err)
		}
		//nolint:gosec // G302: hook dir requires 0750 (holder:agent) group traversal
		if err := os.Chmod(filepath.Dir(hook), 0o750); err != nil {
			return fmt.Errorf("chmod hook dir: %w", err)
		}
	} else {
		for _, dir := range []string{filepath.Dir(filepath.Dir(sock)), filepath.Dir(sock), filepath.Dir(hook)} {
			if err := paths.EnsurePrivateDir(dir); err != nil {
				return err
			}
		}
	}
	ln, err := listenPrivate(sock, "the session's socket")
	if err != nil {
		return err
	}
	hookLn, err := listenPrivate(hook, "the session's hook socket")
	if err != nil {
		ln.Close()
		return err
	}
	if err := ensureHolderSocketPerms(sock, hook, h.guest); err != nil {
		ln.Close()
		hookLn.Close()
		return err
	}
	h.ln, h.hookLn = ln, hookLn
	h.peerCheck = peerCheck
	h.log.Info("sockets open", "peer_check", h.peerCheck)
	return nil
}

// listenPrivate listens on the Unix socket sock, mode 0600, in place of any
// file there. what names the socket in errors.
func listenPrivate(sock, what string) (net.Listener, error) {
	_ = os.Remove(sock)
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", what, err)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		ln.Close()
		return nil, fmt.Errorf("make %s private: %w", what, err)
	}
	return ln, nil
}

// closeSockets closes both listeners, closes all accepted connections and
// waits for their goroutines to exit, and removes the socket files.
func (h *Holder) closeSockets() {
	for _, ln := range []net.Listener{h.ln, h.hookLn} {
		if ln != nil {
			ln.Close()
		}
	}
	h.closeAllConns()
	h.closeInitPin()
	os.Remove(h.socketPath())
	os.Remove(h.hookSocketPath())
	RemoveResourceStats(h.id)
}
