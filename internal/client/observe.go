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

// Parser states for the read-only terminal output observer.
const (
	obsGround uint8 = iota
	obsEsc
	obsEscInter
	obsCSI
	obsDCS
	obsStr
	obsOSC
)

// DCS sub-phases.
const (
	dcsHead uint8 = iota
	dcsPass
	dcsEsc
)

type csiObserver struct {
	prefix   byte
	first    int
	hasFirst bool
	inFirst  bool
	interLen uint8
	invalid  bool
}

type dcsObserver struct {
	phase     uint8
	paramSeen bool
	inter     byte
	interLen  uint8
	decrqss   bool
}

// outputObserver watches session output bytes on their way to the terminal
// and counts the six sequence classes of isolation spec 7.7. It only reads
// bytes and never modifies them.
type outputObserver struct {
	wantDisplay string
	wantName    string
	counts      TerminalObserved

	c1     c1Translator
	state  uint8
	strEsc bool
	csi    csiObserver
	dcs    dcsObserver
	osc    oscObserver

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
		case obsGround:
			i := bytes.IndexByte(b[pos:], 0x1b)
			if i < 0 {
				return
			}
			pos += i + 1
			o.state = obsEsc
		case obsEsc:
			o.stepEsc(b[pos])
			pos++
		case obsEscInter:
			o.stepEscInter(b[pos])
			pos++
		case obsCSI:
			pos += o.stepCSI(b[pos:])
		case obsDCS:
			pos += o.stepDCS(b[pos:])
		case obsStr:
			pos += o.stepStr(b[pos:])
		case obsOSC:
			pos += o.stepOSC(b[pos:])
		default:
			o.state = obsGround
		}
	}
}

func (o *outputObserver) stepEsc(c byte) {
	switch {
	case c == 0x1b:
		o.state = obsEsc
	case c == 0x18 || c == 0x1a:
		o.state = obsGround
	case c < 0x20 || c == 0x7f:
		// C0 controls and DEL keep the ESC state.
	case c == '[':
		o.csi = csiObserver{inFirst: true}
		o.state = obsCSI
	case c == ']':
		o.osc = oscObserver{mode: obsOSCNum, buf: o.osc.buf[:0]}
		o.state = obsOSC
	case c == 'P':
		o.dcs = dcsObserver{phase: dcsHead}
		o.state = obsDCS
	case c == 'X' || c == '^' || c == '_':
		o.strEsc = false
		o.state = obsStr
	case c >= 0x20 && c <= 0x2f:
		o.state = obsEscInter
	default:
		o.state = obsGround
	}
}

func (o *outputObserver) stepEscInter(c byte) {
	switch {
	case c == 0x1b:
		o.state = obsEsc
	case c == 0x18 || c == 0x1a:
		o.state = obsGround
	case c >= 0x30 && c <= 0x7e:
		o.state = obsGround
	}
}

func (o *outputObserver) stepCSI(b []byte) int {
	for i, c := range b {
		switch {
		case c == 0x1b:
			o.state = obsEsc
			return i + 1
		case c == 0x18 || c == 0x1a:
			o.state = obsGround
			return i + 1
		case c < 0x20 || c == 0x7f:
			continue
		case c >= 0x40 && c <= 0x7e:
			o.finishCSI(c)
			o.state = obsGround
			return i + 1
		case c >= 0x3c && c <= 0x3f:
			if !o.csi.hasFirst && o.csi.inFirst && o.csi.prefix == 0 && o.csi.interLen == 0 {
				o.csi.prefix = c
			} else {
				o.csi.invalid = true
			}
		case c >= '0' && c <= '9':
			if o.csi.interLen > 0 {
				o.csi.invalid = true
			} else if o.csi.inFirst {
				o.csi.hasFirst = true
				if o.csi.first < 1000 {
					o.csi.first = o.csi.first*10 + int(c-'0')
				}
			}
		case c == ';' || c == ':':
			if o.csi.interLen > 0 {
				o.csi.invalid = true
			}
			o.csi.inFirst = false
		case c >= 0x20 && c <= 0x2f:
			if o.csi.interLen < 2 {
				o.csi.interLen++
			}
		default:
			o.csi.invalid = true
		}
	}
	return len(b)
}

func (o *outputObserver) finishCSI(final byte) {
	if final == 't' && !o.csi.invalid && o.csi.prefix == 0 && o.csi.interLen == 0 &&
		o.csi.hasFirst && (o.csi.first == 20 || o.csi.first == 21) {
		o.counts.TitleReports++
	}
}

func (o *outputObserver) stepDCS(b []byte) int {
	for i := 0; i < len(b); {
		switch o.dcs.phase {
		case dcsHead:
			if o.stepDCSHead(b[i]) {
				return i + 1
			}
			i++
		case dcsPass:
			n, done := o.stepDCSPass(b[i:])
			i += n
			if done {
				return i
			}
		case dcsEsc:
			c := b[i]
			if c == '\\' {
				if o.dcs.decrqss {
					o.counts.DECRQSSReports++
				}
				o.state = obsGround
				return i + 1
			}
			o.state = obsEsc
			o.stepEsc(c)
			return i + 1
		default:
			o.state = obsGround
			return i
		}
	}
	return len(b)
}

func (o *outputObserver) stepDCSHead(c byte) bool {
	switch {
	case c == 0x1b:
		o.state = obsEsc
		return true
	case c == 0x18 || c == 0x1a:
		o.state = obsGround
		return true
	case c < 0x20 || c == 0x7f:
		return false
	case c >= 0x40 && c <= 0x7e:
		o.dcs.decrqss = !o.dcs.paramSeen && o.dcs.interLen == 1 && o.dcs.inter == '$' && c == 'q'
		o.dcs.phase = dcsPass
		return false
	case c >= 0x20 && c <= 0x2f:
		if o.dcs.interLen == 0 {
			o.dcs.inter = c
		}
		if o.dcs.interLen < 2 {
			o.dcs.interLen++
		}
	default:
		o.dcs.paramSeen = true
	}
	return false
}

func (o *outputObserver) stepDCSPass(b []byte) (int, bool) {
	idx := indexAnyControl(b, 0x1b, 0x18, 0x1a)
	if idx < 0 {
		return len(b), false
	}
	if b[idx] == 0x1b {
		o.dcs.phase = dcsEsc
		return idx + 1, false
	}
	o.state = obsGround
	return idx + 1, true
}

func (o *outputObserver) stepStr(b []byte) int {
	for i := 0; i < len(b); {
		if o.strEsc {
			o.strEsc = false
			c := b[i]
			if c == '\\' {
				o.state = obsGround
				return i + 1
			}
			o.state = obsEsc
			o.stepEsc(c)
			return i + 1
		}
		idx := indexAnyControl(b[i:], 0x1b, 0x18, 0x1a)
		if idx < 0 {
			return len(b)
		}
		i += idx
		if b[i] == 0x1b {
			o.strEsc = true
			i++
			continue
		}
		o.state = obsGround
		return i + 1
	}
	return len(b)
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
