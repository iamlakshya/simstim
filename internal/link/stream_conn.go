package link

import (
	"fmt"
	"net"
	"time"
)

// SetDeadline sets the read and write deadlines.
func (st *Stream) SetDeadline(t time.Time) error {
	if err := st.SetReadDeadline(t); err != nil {
		return err
	}
	return st.SetWriteDeadline(t)
}

// SetReadDeadline sets the time after which a Read fails with
// os.ErrDeadlineExceeded. The zero time means no deadline.
func (st *Stream) SetReadDeadline(t time.Time) error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	if err := st.deadlineErr(); err != nil {
		return err
	}
	st.rdl = t
	st.readQ.wake()
	return nil
}

// SetWriteDeadline sets the time after which a Write fails with
// os.ErrDeadlineExceeded. The zero time means no deadline. It also bounds
// the wait of Close.
func (st *Stream) SetWriteDeadline(t time.Time) error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	if err := st.deadlineErr(); err != nil {
		return err
	}
	st.wdl = t
	st.writeQ.wake()
	return nil
}

// deadlineErr is why a deadline cannot be set. Under s.mu.
func (st *Stream) deadlineErr() error {
	switch {
	case st.closedLocal:
		return net.ErrClosed
	case st.s.closed:
		return st.s.err
	}
	return nil
}

// Addr is the address of one end of a stream.
type Addr struct {
	Side Side
	Kind Kind
	ID   uint32
}

// Network is "link".
func (Addr) Network() string { return "link" }

// String is the side, the kind and the stream ID, such as "guest/egress/4".
func (a Addr) String() string { return fmt.Sprintf("%s/%s/%d", a.Side, a.Kind, a.ID) }

// LocalAddr is this end of the stream.
func (st *Stream) LocalAddr() net.Addr { return Addr{st.s.side, st.kind, st.id} }

// RemoteAddr is the other end of the stream.
func (st *Stream) RemoteAddr() net.Addr { return Addr{st.s.side.other(), st.kind, st.id} }
