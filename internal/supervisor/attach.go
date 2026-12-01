package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
)

// allowedFromClientAttach lists frame types the supervisor accepts from a
// connected bridge/client on the session socket while attached (spec 6.3).
func allowedFromClientAttach(t proto.Type) bool {
	switch t {
	case proto.TInput, proto.TResize, proto.TDetach, proto.TTrace, proto.TPing:
		return true
	default:
		return false
	}
}

// allowedFromGuest lists frame types the supervisor forwards from a guest
// holder stream to the bridge (spec 6.3). Any other type closes the connection.
func allowedFromGuest(t proto.Type) bool {
	switch t {
	case proto.THello, proto.TError, proto.TPong, proto.TResponse,
		proto.TAttached, proto.TOutput, proto.TSnapshot, proto.TEnded, proto.TEvent:
		return true
	default:
		return false
	}
}

// handleAttach pumps frames between conn (the bridge) and a link.KindHolder
// stream. It enforces the frame-type allowlist in both directions and NEVER
// reads or modifies TOutput or TSnapshot payloads (byte-exact).
func (s *Supervisor) handleAttach(sessionID string, conn net.Conn, r *bufio.Reader, w *proto.Writer, attachFrame proto.Frame) {
	s.attached.Add(1)
	defer s.attached.Add(-1)
	var a proto.Attach
	if json.Unmarshal(attachFrame.Payload, &a) == nil {
		s.noteAttach(sessionID, a)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	st, hr, hw, err := s.openHolderStream(ctx, sessionID)
	cancel()
	if err != nil {
		_ = w.WriteJSON(proto.TError, proto.Error{Code: "attach_failed", Message: err.Error(), Hint: "List sessions; it may have been stopped."})
		return
	}
	if err := hw.Write(proto.TAttach, attachFrame.Payload); err != nil {
		_ = st.Close()
		return
	}
	s.everAttached.Store(true)

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = st.Close()
			_ = conn.Close()
		})
	}
	defer closeBoth()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer closeBoth()
		s.pumpGuestToBridge(hr, w)
	}()
	go func() {
		defer wg.Done()
		defer closeBoth()
		s.pumpBridgeToGuest(r, w, hw)
	}()
	wg.Wait()
}

// pumpGuestToBridge forwards allowlisted frames from the guest holder stream to
// the bridge without ever reading or mutating TOutput or TSnapshot payloads.
func (s *Supervisor) pumpGuestToBridge(hr *bufio.Reader, w *proto.Writer) {
	for {
		f, err := proto.Read(hr)
		if err != nil {
			return
		}
		if !allowedFromGuest(f.Type) {
			s.refuseFrame("guest", f.Type)
			return
		}
		if f.Type != proto.TOutput && f.Type != proto.TSnapshot && len(f.Payload) > maxGuestControlFrame {
			s.refuseFrame("guest", f.Type)
			return
		}
		payload := f.Payload
		if f.Type == proto.TAttached && !s.isWallNoneSafe() {
			payload = markAttachedWalled(payload)
		}
		if err := w.Write(f.Type, payload); err != nil {
			return
		}
	}
}

// pumpBridgeToGuest forwards allowlisted attach frames from the bridge to the
// guest holder stream.
func (s *Supervisor) pumpBridgeToGuest(r *bufio.Reader, w, hw *proto.Writer) {
	for {
		f, err := proto.Read(r)
		if err != nil {
			return
		}
		if !allowedFromClientAttach(f.Type) {
			s.refuseFrame("client", f.Type)
			return
		}
		if !s.forwardAttachFrame(f, w, hw) {
			return
		}
	}
}

func (s *Supervisor) forwardAttachFrame(f proto.Frame, w, hw *proto.Writer) bool {
	switch f.Type {
	case proto.TPing:
		return w.Write(proto.TPong, f.Payload) == nil
	case proto.TInput:
		s.noteTyping(f.Payload)
		return hw.Write(f.Type, f.Payload) == nil
	case proto.TDetach:
		_ = hw.Write(f.Type, f.Payload)
		return false
	default:
		return hw.Write(f.Type, f.Payload) == nil
	}
}
