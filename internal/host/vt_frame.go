package host

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/redact"
)

// validVTFrame reports whether kind is a known shadow terminal protocol frame.
func validVTFrame(kind byte) bool {
	switch kind {
	case vtFrameData, vtFrameResize, vtFrameSnapshot, vtFrameQueries,
		vtFrameProfile, vtFrameDump, vtFrameSync, vtFrameWrite, vtFrameEvent:
		return true
	default:
		return false
	}
}

// vtFrameSize checks the wire length and header arithmetic before allocation.
func vtFrameSize(n int) (int, error) {
	if n < 0 || uint64(n) > math.MaxUint32 || n > math.MaxInt-5 {
		return 0, fmt.Errorf("shadow terminal payload size %d cannot fit a frame. Try: use a smaller terminal profile", n)
	}
	return 5 + n, nil
}

// vtFrame encodes one frame without truncating its wire length.
func vtFrame(kind byte, payload []byte) ([]byte, error) {
	size, err := vtFrameSize(len(payload))
	if err != nil {
		return nil, err
	}
	f := make([]byte, size)
	f[0] = kind
	binary.LittleEndian.PutUint32(f[1:], uint32(len(payload))) //nolint:gosec // G115: vtFrameSize checked the uint32 wire length and host int bound.
	copy(f[5:], payload)
	return f, nil
}

// clamp16 is n as a uint16: a negative n is 0, and a larger one the largest.
// It is for pixel sizes. Columns and rows use clampCols and clampRows.
func clamp16(n int) uint16 {
	return uint16(min(max(n, 0), 0xffff))
}

// clamp32 is n as a uint32: a negative n is 0, and a larger one the largest.
func clamp32(n int) uint32 {
	return uint32(min(max(int64(n), 0), math.MaxUint32))
}

// vtLogWriter passes the child's stderr to the log, a line at a time,
// redacting credential token shapes and stripping terminal control characters
// before writing to holder.log.
type vtLogWriter struct {
	log *slog.Logger
	buf []byte
}

func (w *vtLogWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		w.logLine(w.buf[:i])
		w.buf = w.buf[i+1:]
	}
	if len(w.buf) > 4096 {
		w.logLine(w.buf)
		w.buf = nil
	}
	return len(p), nil
}

func (w *vtLogWriter) logLine(raw []byte) {
	trimmed := bytes.TrimRight(raw, "\r")
	redacted, _ := redact.TokenShapes(redact.StripANSI(trimmed))
	cleaned := api.CleanText(string(redacted), len(redacted))
	w.log.Info("shadow terminal stderr", "line", cleaned)
}
