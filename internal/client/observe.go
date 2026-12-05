package client

import (
	"bytes"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

// TerminalObserved counts risky terminal escape sequences observed in a
// session's output during an attach (isolation spec 7.7). Observation is
// read-only and never changes a byte sent to the terminal.
type TerminalObserved struct {
	OSC52Writes          int
	SpoofedNotifications int
	TitleReports         int
	DECRQSSReports       int
	OSC1337Files         int
	KittyFileTransfers   int
}

// Any reports whether any observed sequence count is non-zero.
func (o TerminalObserved) Any() bool {
	return o.Total() > 0
}

// Total returns the sum of all observed sequence counts.
func (o TerminalObserved) Total() int {
	return o.OSC52Writes + o.SpoofedNotifications + o.TitleReports +
		o.DECRQSSReports + o.OSC1337Files + o.KittyFileTransfers
}

// DetachNotice formats a plain-English summary of the observed sequences for
// display after an attach ends, or "" when nothing risky was seen (spec 7.7).
func (o TerminalObserved) DetachNotice(sessionName string) string {
	if !o.Any() {
		return ""
	}
	name := strings.TrimSpace(CleanLine(sessionName))
	if name == "" {
		name = "This session"
	}
	parts := make([]string, 0, 6)
	if o.OSC52Writes > 0 {
		parts = append(parts, fmtTimes("wrote to your clipboard", o.OSC52Writes))
	}
	if o.SpoofedNotifications > 0 {
		parts = append(parts, fmtCount("sent", "notification", "notifications", o.SpoofedNotifications)+" copying "+brand.DisplayName+"'s title")
	}
	if o.TitleReports > 0 {
		parts = append(parts, fmtCount("requested", "title report", "title reports", o.TitleReports))
	}
	if o.DECRQSSReports > 0 {
		parts = append(parts, fmtCount("requested", "DECRQSS report", "DECRQSS reports", o.DECRQSSReports))
	}
	if o.OSC1337Files > 0 {
		parts = append(parts, fmtCount("sent", "OSC 1337 file transfer", "OSC 1337 file transfers", o.OSC1337Files))
	}
	if o.KittyFileTransfers > 0 {
		parts = append(parts, fmtCount("started", "kitty file transfer", "kitty file transfers", o.KittyFileTransfers))
	}
	return name + " " + joinEnglish(parts) + "."
}

func fmtTimes(verb string, n int) string {
	if n == 1 {
		return verb + " once"
	}
	return verb + " " + strconv.Itoa(n) + " times"
}

func fmtCount(verb, singular, plural string, n int) string {
	if n == 1 {
		return verb + " 1 " + singular
	}
	return verb + " " + strconv.Itoa(n) + " " + plural
}

func joinEnglish(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	case 2:
		return parts[0] + " and " + parts[1]
	default:
		return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
	}
}

type csiObserver struct {
	prefix   byte
	first    int
	hasFirst bool
	inFirst  bool
}

type dcsObserver struct {
	paramSeen bool
	inter     byte
	interLen  uint8
	decrqss   bool
	awaitST   bool
}

// outputObserver watches session output bytes on their way to the terminal
// and counts the six sequence classes of isolation spec 7.7. It only reads
// bytes and never modifies them. Terminal framing shares clip_vt.go's vtNextX
// state table after clip_c1.go's C1 translation so the observer and paste guard
// cannot drift on escape boundaries.
type outputObserver struct {
	wantDisplay string
	wantName    string
	counts      TerminalObserved

	c1    c1Translator
	state uint8 // vtGround..vtString from clip_vt.go
	csi   csiObserver
	dcs   dcsObserver
	osc   oscObserver

	osc99Titles    map[string][]byte
	osc99Order     []string
	kitty5113IDs   map[string]bool
	kitty5113Order []string
}

func newOutputObserver(hostName string) *outputObserver {
	o := &outputObserver{}
	host := strings.TrimSpace(CleanLine(hostName))
	if host != "" {
		o.wantDisplay = normalizeObservedTitle(brand.DisplayName + " · " + host)
		if brand.Name != brand.DisplayName {
			o.wantName = normalizeObservedTitle(brand.Name + " · " + host)
		}
	}
	return o
}

func (o *outputObserver) result() TerminalObserved {
	if o == nil {
		return TerminalObserved{}
	}
	return o.counts
}

// observe reads session output bytes without changing them.
func (o *outputObserver) observe(b []byte) {
	if o == nil || len(b) == 0 {
		return
	}
	b = o.c1.translate(b)
	pos := 0
	for pos < len(b) {
		switch o.state {
		case vtGround:
			i := bytes.IndexByte(b[pos:], 0x1b)
			if i < 0 {
				return
			}
			pos += i + 1
			o.state = vtEscape
		case vtEscape:
			o.stepEsc(b[pos])
			pos++
		case vtEscInter:
			o.state = vtNextX[vtEscInter][b[pos]]
			pos++
		case vtCSIEntry, vtCSIParam, vtCSIInter, vtCSIIgnore:
			pos += o.stepCSI(b[pos:])
		case vtDCSEntry, vtDCSParam, vtDCSInter, vtDCSIgnore, vtDCSPass:
			pos += o.stepDCS(b[pos:])
		case vtString:
			pos += o.stepStr(b[pos:])
		case vtOSC:
			pos += o.stepOSC(b[pos:])
		default:
			o.state = vtGround
		}
	}
}

func (o *outputObserver) stepEsc(c byte) {
	next := vtNextX[vtEscape][c]
	if o.dcs.awaitST {
		if c == '\\' {
			o.counts.DECRQSSReports++
			o.dcs.awaitST = false
		} else if c == 0x1b || next != vtEscape {
			o.dcs.awaitST = false
		}
	}
	switch next {
	case vtCSIEntry:
		o.csi = csiObserver{inFirst: true}
	case vtOSC:
		o.osc = oscObserver{mode: obsOSCNum, buf: o.osc.buf[:0]}
	case vtDCSEntry:
		o.dcs = dcsObserver{}
	}
	o.state = next
}

func (o *outputObserver) stepCSI(b []byte) int {
	for i, c := range b {
		prev := o.state
		next := vtNextX[prev][c]
		switch prev {
		case vtCSIEntry:
			switch {
			case c >= 0x3c && c <= 0x3f:
				o.csi.prefix = c
			case c >= '0' && c <= '9':
				o.csi.hasFirst = true
				o.csi.first = int(c - '0')
			case c == ';':
				o.csi.inFirst = false
			}
		case vtCSIParam:
			switch {
			case c >= '0' && c <= '9':
				if o.csi.inFirst {
					o.csi.hasFirst = true
					if o.csi.first < 1000 {
						o.csi.first = o.csi.first*10 + int(c-'0')
					}
				}
			case c == ';' || c == ':':
				o.csi.inFirst = false
			}
		}
		if next == vtGround && c >= 0x40 && c <= 0x7e && (prev == vtCSIEntry || prev == vtCSIParam) {
			o.finishCSI(c)
		}
		o.state = next
		if next == vtGround || next == vtEscape {
			return i + 1
		}
	}
	return len(b)
}

func (o *outputObserver) finishCSI(final byte) {
	if final == 't' && o.csi.prefix == 0 && o.csi.hasFirst && (o.csi.first == 20 || o.csi.first == 21) {
		o.counts.TitleReports++
	}
}

func (o *outputObserver) stepDCS(b []byte) int {
	for i := 0; i < len(b); {
		if o.state == vtDCSPass {
			n, done := o.stepDCSPass(b[i:])
			i += n
			if done {
				return i
			}
			continue
		}
		c := b[i]
		prev := o.state
		next := vtNextX[prev][c]
		switch next {
		case vtDCSParam:
			o.dcs.paramSeen = true
		case vtDCSInter:
			if c >= 0x20 && c <= 0x2f {
				if o.dcs.interLen == 0 {
					o.dcs.inter = c
				}
				if o.dcs.interLen < 2 {
					o.dcs.interLen++
				}
			}
		case vtDCSPass:
			if prev != vtDCSPass {
				o.dcs.decrqss = !o.dcs.paramSeen && prev == vtDCSInter && o.dcs.interLen == 1 && o.dcs.inter == '$' && c == 'q'
			}
		}
		o.state = next
		i++
		if next == vtGround || next == vtEscape {
			return i
		}
	}
	return len(b)
}

func (o *outputObserver) stepDCSPass(b []byte) (int, bool) {
	idx := indexAnyControl(b, 0x1b, 0x18, 0x1a)
	if idx < 0 {
		return len(b), false
	}
	c := b[idx]
	next := vtNextX[vtDCSPass][c]
	if next == vtEscape {
		o.dcs.awaitST = o.dcs.decrqss
		o.dcs.decrqss = false
	} else {
		o.dcs = dcsObserver{}
	}
	o.state = next
	return idx + 1, true
}

func (o *outputObserver) stepStr(b []byte) int {
	idx := indexAnyControl(b, 0x1b, 0x18, 0x1a)
	if idx < 0 {
		return len(b)
	}
	o.state = vtNextX[vtString][b[idx]]
	return idx + 1
}

// indexAnyControl returns the first index of a, b or c in s, or -1.
func indexAnyControl(s []byte, a, b, c byte) int {
	best := bytes.IndexByte(s, a)
	end := len(s)
	if best >= 0 {
		end = best
	}
	if i := bytes.IndexByte(s[:end], b); i >= 0 {
		best, end = i, i
	}
	if i := bytes.IndexByte(s[:end], c); i >= 0 {
		best = i
	}
	return best
}
