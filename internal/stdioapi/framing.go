package stdioapi

import (
	"bufio"
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/schema"
)

type lineWriter struct {
	mu          sync.Mutex
	w           io.Writer
	maxBytes    int
	aborted     atomic.Bool
	abortOnce   sync.Once
	interrupted atomic.Bool
}

var (
	jsonMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
)

func (lw *lineWriter) encodeJSON(v any) ([]byte, error) {
	limit := lw.maxBytes
	if limit <= 0 {
		limit = MaxLineBytes
	}
	dst := &boundedSafeBuf{limit: limit - 1}
	if err := encodeBoundedJSON(dst, v); err != nil {
		return nil, err
	}
	dst.buf = append(dst.buf, '\n')
	return dst.buf, nil
}

type boundedSafeBuf struct {
	buf   []byte
	limit int
}

func (b *boundedSafeBuf) tooLarge() error {
	return fmt.Errorf("%w (exceeds limit %d bytes)", errResponseTooLarge, b.limit+1)
}

func (b *boundedSafeBuf) writeByte(c byte) error {
	if len(b.buf)+1 > b.limit {
		return b.tooLarge()
	}
	b.buf = append(b.buf, c)
	return nil
}

func (b *boundedSafeBuf) writeRaw(s string) error {
	if len(b.buf)+len(s) > b.limit {
		return b.tooLarge()
	}
	b.buf = append(b.buf, s...)
	return nil
}

func (b *boundedSafeBuf) writeSafe(raw []byte) error {
	for i := 0; i < len(raw); {
		r, n := utf8.DecodeRune(raw[i:])
		if r < 0x7f || !api.Unclean(r) {
			if len(b.buf)+n > b.limit {
				return b.tooLarge()
			}
			b.buf = append(b.buf, raw[i:i+n]...)
			i += n
			continue
		}
		if r > 0xffff {
			if len(b.buf)+12 > b.limit {
				return b.tooLarge()
			}
			hi, lo := utf16.EncodeRune(r)
			b.buf = fmt.Appendf(b.buf, `\u%04x\u%04x`, hi, lo)
		} else {
			if len(b.buf)+6 > b.limit {
				return b.tooLarge()
			}
			b.buf = fmt.Appendf(b.buf, `\u%04x`, r)
		}
		i += n
	}
	return nil
}

func encodeBoundedJSON(dst *boundedSafeBuf, v any) error {
	switch x := v.(type) {
	case rpcResponse:
		if x.Error == nil && x.Result != nil {
			return encodeBoundedRPCResponse(dst, x)
		}
	case *rpcResponse:
		if x != nil && x.Error == nil && x.Result != nil {
			return encodeBoundedRPCResponse(dst, *x)
		}
	case schema.APIHostListResult:
		return encodeBoundedHostList(dst, x)
	case *schema.APIHostListResult:
		if x != nil {
			return encodeBoundedHostList(dst, *x)
		}
	case schema.APISessionListResult:
		return encodeBoundedSessionList(dst, x)
	case *schema.APISessionListResult:
		if x != nil {
			return encodeBoundedSessionList(dst, *x)
		}
	case schema.HostSessions:
		return encodeBoundedHostSessions(dst, x)
	case *schema.HostSessions:
		if x != nil {
			return encodeBoundedHostSessions(dst, *x)
		}
	case schema.APIEventsWatchResult:
		if len(x.Events) > 0 {
			return encodeBoundedWatchResult(dst, x)
		}
	case *schema.APIEventsWatchResult:
		if x != nil && len(x.Events) > 0 {
			return encodeBoundedWatchResult(dst, *x)
		}
	}
	return encodeBoundedValue(dst, reflect.ValueOf(v))
}

func encodeBoundedHostList(dst *boundedSafeBuf, r schema.APIHostListResult) error {
	if err := dst.writeRaw(fmt.Sprintf(`{"v":%d,"hosts":`, r.V)); err != nil {
		return err
	}
	if err := encodeBoundedValue(dst, reflect.ValueOf(r.Hosts)); err != nil {
		return err
	}
	return dst.writeByte('}')
}

func encodeBoundedSessionList(dst *boundedSafeBuf, r schema.APISessionListResult) error {
	if err := dst.writeRaw(fmt.Sprintf(`{"v":%d,"hosts":`, r.V)); err != nil {
		return err
	}
	if err := encodeBoundedValue(dst, reflect.ValueOf(r.Hosts)); err != nil {
		return err
	}
	return dst.writeByte('}')
}

func encodeBoundedHostSessions(dst *boundedSafeBuf, r schema.HostSessions) error {
	if err := dst.writeRaw(fmt.Sprintf(`{"v":%d,"host":`, r.V)); err != nil {
		return err
	}
	if err := encodeLeafJSON(dst, r.Host); err != nil {
		return err
	}
	if err := dst.writeRaw(`,"sessions":`); err != nil {
		return err
	}
	if err := encodeBoundedValue(dst, reflect.ValueOf(r.Sessions)); err != nil {
		return err
	}
	if r.Error != "" {
		if err := dst.writeRaw(`,"error":`); err != nil {
			return err
		}
		if err := encodeLeafJSON(dst, r.Error); err != nil {
			return err
		}
	}
	return dst.writeByte('}')
}

func encodeBoundedRPCResponse(dst *boundedSafeBuf, r rpcResponse) error {
	if err := dst.writeRaw(`{"jsonrpc":`); err != nil {
		return err
	}
	if err := encodeLeafJSON(dst, r.JSONRPC); err != nil {
		return err
	}
	if err := dst.writeRaw(`,"id":`); err != nil {
		return err
	}
	if err := encodeLeafJSON(dst, r.ID); err != nil {
		return err
	}
	if err := dst.writeRaw(`,"result":`); err != nil {
		return err
	}
	if err := encodeBoundedJSON(dst, r.Result); err != nil {
		return err
	}
	return dst.writeByte('}')
}

func encodeBoundedWatchResult(dst *boundedSafeBuf, r schema.APIEventsWatchResult) error {
	if err := dst.writeRaw(fmt.Sprintf(`{"v":%d,"following":%t`, r.V, r.Following)); err != nil {
		return err
	}
	if r.SubscriptionID != "" {
		if err := dst.writeRaw(`,"subscription_id":`); err != nil {
			return err
		}
		if err := encodeLeafJSON(dst, r.SubscriptionID); err != nil {
			return err
		}
	}
	if err := dst.writeRaw(`,"events":`); err != nil {
		return err
	}
	if err := encodeBoundedValue(dst, reflect.ValueOf(r.Events)); err != nil {
		return err
	}
	return dst.writeByte('}')
}

func encodeBoundedValue(dst *boundedSafeBuf, rv reflect.Value) error {
	if !rv.IsValid() {
		return dst.writeRaw("null")
	}
	for rv.Kind() == reflect.Interface || rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return dst.writeRaw("null")
		}
		if hasCustomMarshaler(rv.Type()) {
			return encodeLeafJSON(dst, rv.Interface())
		}
		rv = rv.Elem()
	}
	if rv.Kind() == reflect.Slice && rv.Type().Elem().Kind() != reflect.Uint8 && !hasCustomMarshaler(rv.Type()) {
		if rv.IsNil() {
			return dst.writeRaw("null")
		}
		if err := dst.writeByte('['); err != nil {
			return err
		}
		for i := range rv.Len() {
			if i > 0 {
				if err := dst.writeByte(','); err != nil {
					return err
				}
			}
			if err := encodeBoundedJSON(dst, rv.Index(i).Interface()); err != nil {
				return err
			}
		}
		return dst.writeByte(']')
	}
	return encodeLeafJSON(dst, rv.Interface())
}

func hasCustomMarshaler(t reflect.Type) bool {
	return t.Implements(jsonMarshalerType) || t.Implements(textMarshalerType) ||
		reflect.PointerTo(t).Implements(jsonMarshalerType) || reflect.PointerTo(t).Implements(textMarshalerType)
}

func encodeLeafJSON(dst *boundedSafeBuf, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("%w: %w", errEncodeMessage, err)
	}
	return dst.writeSafe(raw)
}

func (lw *lineWriter) writeLine(line []byte) error {
	if lw.aborted.Load() {
		return errTransportClosed
	}
	lw.mu.Lock()
	defer lw.mu.Unlock()
	if lw.aborted.Load() {
		return errTransportClosed
	}
	if _, err := lw.w.Write(line); err != nil {
		return fmt.Errorf("%w: %w", errTransportWrite, err)
	}
	return nil
}

func (lw *lineWriter) writeJSON(v any) error {
	line, err := lw.encodeJSON(v)
	if err != nil {
		return err
	}
	return lw.writeLine(line)
}

func (lw *lineWriter) abort() bool {
	lw.aborted.Store(true)
	lw.abortOnce.Do(func() {
		lw.interrupted.Store(interruptWriter(lw.w))
	})
	return lw.interrupted.Load()
}

func isTransportWriteError(err error) bool {
	return errors.Is(err, errTransportWrite)
}

func interruptReader(r io.Reader) bool {
	if d, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok {
		if d.SetReadDeadline(time.Now()) == nil {
			return true
		}
	}
	if c, ok := r.(io.Closer); ok {
		_ = c.Close()
		return true
	}
	return false
}

func interruptWriter(w io.Writer) bool {
	interrupted := false
	if d, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		if d.SetWriteDeadline(time.Now()) == nil {
			interrupted = true
		}
	}
	if c, ok := w.(io.Closer); ok {
		_ = c.Close()
		interrupted = true
	}
	return interrupted
}

// readBoundedLine reads one '\n'-delimited line up to maxBytes. When a line
// exceeds maxBytes, it drains up to maxDrain additional bytes looking for '\n'
// (or EOF): if found within maxDrain it returns errLineTooLong so the server
// can reply and continue; otherwise it returns errLineDrainExceeded.
func readBoundedLine(r *bufio.Reader, maxBytes, maxDrain int) ([]byte, error) {
	var buf bytes.Buffer
	oversized := false
	drained := 0

	for {
		chunk, err := r.ReadSlice('\n')
		switch {
		case oversized:
			drained += len(chunk)
		case buf.Len()+len(chunk) > maxBytes:
			oversized = true
			drained = buf.Len() + len(chunk) - maxBytes
			buf.Reset()
		default:
			_, _ = buf.Write(chunk)
		}

		if oversized && drained > maxDrain {
			return nil, errLineDrainExceeded
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err == nil {
			if oversized {
				return nil, errLineTooLong
			}
			return bytes.TrimRight(buf.Bytes(), "\r\n"), nil
		}
		if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read JSON-RPC line: %w", err)
		}
		if oversized {
			return nil, errLineTooLong
		}
		if buf.Len() == 0 {
			return nil, io.EOF
		}
		return bytes.TrimRight(buf.Bytes(), "\r\n"), nil
	}
}
