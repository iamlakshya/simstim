package host

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

// snapshotLines is how much scrollback a new client gets in a snapshot.
const snapshotLines = 5000

// startVT starts the shadow terminal that sits next to this binary. Without it
// the holder still works: new clients get the raw ring instead of a snapshot.
func (h *Holder) startVT() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	path := filepath.Join(filepath.Dir(exe), brand.VTBinary)
	if _, err := os.Stat(path); err != nil {
		alt := filepath.Join(filepath.Dir(exe), "bin", brand.VTBinary)
		if _, err2 := os.Stat(alt); err2 == nil {
			path = alt
		} else {
			h.log.Info("no shadow terminal, new clients get the raw output", "path", path)
			return
		}
	}
	h.startVTWith(path)
}

func (h *Holder) startVTWith(path string) {
	ptyOut := make(chan []byte, ptyOutQueue)
	ptyOutStop := make(chan struct{})
	h.mu.Lock()
	cols, rows := h.m.Term.Cols, h.m.Term.Rows
	tp, tpv := envValue(h.m.Env, "TERM_PROGRAM"), envValue(h.m.Env, "TERM_PROGRAM_VERSION")
	h.mu.Unlock()
	vt, err := StartVT(VTOptions{
		Path: path, Cols: cols, Rows: rows,
		History: func() ([]byte, int64) {
			h.mu.Lock()
			defer h.mu.Unlock()
			d, _ := h.ring.ReadFrom(h.ring.Start())
			return d, h.ring.Start()
		},
		OnWrite: func(p []byte) {
			select {
			case <-ptyOutStop:
			default:
				select {
				case ptyOut <- append([]byte(nil), p...):
				case <-ptyOutStop:
				default: // the agent is not reading its input; drop the reply
				}
			}
		},
		Log: h.log,
	})
	if err != nil {
		close(ptyOutStop)
		h.log.Warn("shadow terminal did not start", "err", err)
		return
	}
	h.ptyOut = ptyOut
	h.life.ptyOutStop = ptyOutStop
	h.life.ptyOutWG.Add(1)
	go func() {
		defer h.life.ptyOutWG.Done()
		for {
			select {
			case <-ptyOutStop:
				return
			case b := <-ptyOut:
				_ = h.writePTYCancel(b, ptyOutStop)
			}
		}
	}()
	if tp != "" {
		if err := vt.SetProfile(VTProfile{XTVersion: strings.TrimSpace(tp + " " + tpv)}); err != nil {
			h.log.Warn("shadow terminal profile was refused", "err", err)
		}
	}
	vt.AnswerQueries(true) // no client yet
	h.mu.Lock()
	h.vt = vt
	h.mu.Unlock()
}
