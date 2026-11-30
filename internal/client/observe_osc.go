package client

import (
	"bytes"
	"encoding/base64"
	"strings"
)

// OSC sub-modes for the read-only terminal output observer.
const (
	obsOSCNum uint8 = iota
	obsOSCSkip
	obsOSC52Sel
	obsOSC52Data
	obsOSC777Sub
	obsOSC777Title
	obsOSC777Done
	obsOSC99Meta
	obsOSC99Title
	obsOSC99Finish
	obsOSC9Text
	obsOSC1337Key
	obsOSC1337File
	obsOSC5113
)

const (
	obsMaxOSCSub    = 16
	obsMaxOSCKey    = 32
	obsMaxOSC99Meta = 256
	obsMaxTitle     = 512
	obsMaxTitleB64  = 700
	obsMaxOSC9      = 256
	obsMaxOSC99IDs  = 16
	obsMax5113IDs   = 64
)

type osc99Meta struct {
	part       string
	id         string
	unfinished bool
	encoded    bool
}

type kitty5113Packet struct {
	key    [12]byte
	keyLen int
	inVal  bool
	val    [64]byte
	valLen int
	action string
	id     string
	hasAny bool
}

type oscObserver struct {
	mode       uint8
	num        [6]byte
	numLen     uint8
	osc52Len   uint8
	osc52First byte
	buf        []byte
	osc99      osc99Meta
	k5113      kitty5113Packet
}

func (o *outputObserver) stepOSC(b []byte) int {
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c == 0x07:
			o.finishOSC()
			o.state = obsGround
			return i + 1
		case c == 0x1b:
			o.finishOSC()
			o.state = obsEsc
			return i + 1
		case c == 0x18 || c == 0x1a:
			o.state = obsGround
			return i + 1
		case c < 0x20:
			i++
		case o.canFastSkipOSC():
			i += textRun(b[i:])
		default:
			o.oscByte(c)
			i++
		}
	}
	return len(b)
}

func (o *outputObserver) canFastSkipOSC() bool {
	switch o.osc.mode {
	case obsOSCSkip, obsOSC777Done, obsOSC99Finish, obsOSC1337File:
		return true
	case obsOSC52Data:
		return o.osc.osc52Len >= 2
	default:
		return false
	}
}

func (o *outputObserver) oscByte(c byte) {
	switch o.osc.mode {
	case obsOSCNum:
		o.oscNumByte(c)
	case obsOSC52Sel:
		if c == ';' {
			o.osc.mode = obsOSC52Data
			o.osc.osc52Len, o.osc.osc52First = 0, 0
		}
	case obsOSC52Data:
		if o.osc.osc52Len == 0 {
			o.osc.osc52First = c
		}
		if o.osc.osc52Len < 2 {
			o.osc.osc52Len++
		}
	case obsOSC777Sub:
		o.osc777SubByte(c)
	case obsOSC777Title:
		o.osc777TitleByte(c)
	case obsOSC99Meta:
		o.osc99MetaByte(c)
	case obsOSC99Title:
		limit := obsMaxTitle
		if o.osc.osc99.encoded {
			limit = obsMaxTitleB64
		}
		if len(o.osc.buf) < limit {
			o.osc.buf = append(o.osc.buf, c)
		}
	case obsOSC9Text:
		if len(o.osc.buf) < obsMaxOSC9 {
			o.osc.buf = append(o.osc.buf, c)
		}
	case obsOSC1337Key:
		o.osc1337KeyByte(c)
	case obsOSC5113:
		o.osc5113Byte(c)
	default:
		o.osc.mode = obsOSCSkip
	}
}

func (o *outputObserver) oscNumByte(c byte) {
	switch {
	case c == '0' && o.osc.numLen == 0:
		// Ignore leading zeros such as OSC 052.
	case c >= '0' && c <= '9' && int(o.osc.numLen) < len(o.osc.num):
		o.osc.num[o.osc.numLen] = c
		o.osc.numLen++
	case c == ';':
		o.osc.buf = o.osc.buf[:0]
		switch string(o.osc.num[:o.osc.numLen]) {
		case "52":
			o.osc.mode = obsOSC52Sel
		case "777":
			o.osc.mode = obsOSC777Sub
		case "99":
			o.osc.mode = obsOSC99Meta
		case "9":
			o.osc.mode = obsOSC9Text
		case "1337":
			o.osc.mode = obsOSC1337Key
		case "5113":
			o.osc.mode = obsOSC5113
			o.osc.k5113 = kitty5113Packet{}
		default:
			o.osc.mode = obsOSCSkip
		}
	default:
		o.osc.mode = obsOSCSkip
	}
}

func (o *outputObserver) osc777SubByte(c byte) {
	if c == ';' {
		if bytes.EqualFold(o.osc.buf, []byte("notify")) {
			o.osc.buf = o.osc.buf[:0]
			o.osc.mode = obsOSC777Title
		} else {
			o.osc.mode = obsOSCSkip
		}
		return
	}
	if len(o.osc.buf) < obsMaxOSCSub {
		o.osc.buf = append(o.osc.buf, c)
	} else {
		o.osc.mode = obsOSCSkip
	}
}

func (o *outputObserver) osc777TitleByte(c byte) {
	if c == ';' {
		o.osc.mode = obsOSC777Done
		return
	}
	if len(o.osc.buf) == 0 && (c == ' ' || c == '\t') {
		return
	}
	if len(o.osc.buf) < obsMaxTitle {
		o.osc.buf = append(o.osc.buf, c)
	}
}

func (o *outputObserver) osc99MetaByte(c byte) {
	if c == ';' {
		m := parseOSC99Meta(o.osc.buf)
		o.osc.osc99 = m
		o.osc.buf = o.osc.buf[:0]
		switch {
		case m.part == "" || m.part == "title":
			o.osc.mode = obsOSC99Title
		case !m.unfinished && len(o.osc99Titles[m.id]) > 0:
			o.osc.mode = obsOSC99Finish
		default:
			o.osc.mode = obsOSCSkip
		}
		return
	}
	if len(o.osc.buf) < obsMaxOSC99Meta {
		o.osc.buf = append(o.osc.buf, c)
	}
}

func parseOSC99Meta(raw []byte) osc99Meta {
	var m osc99Meta
	for len(raw) > 0 {
		var field []byte
		field, raw, _ = bytes.Cut(raw, []byte(":"))
		k, v, ok := bytes.Cut(field, []byte("="))
		if !ok {
			continue
		}
		switch string(k) {
		case "p":
			m.part = string(v)
		case "d":
			m.unfinished = len(v) == 1 && v[0] == '0'
		case "e":
			m.encoded = len(v) == 1 && v[0] == '1'
		case "i":
			if len(v) > 64 {
				v = v[:64]
			}
			m.id = string(v)
		}
	}
	return m
}

func (o *outputObserver) osc1337KeyByte(c byte) {
	if c == '=' {
		if bytes.EqualFold(o.osc.buf, []byte("File")) || bytes.EqualFold(o.osc.buf, []byte("MultipartFile")) {
			o.osc.mode = obsOSC1337File
		} else {
			o.osc.mode = obsOSCSkip
		}
		return
	}
	if len(o.osc.buf) < obsMaxOSCKey {
		o.osc.buf = append(o.osc.buf, c)
	} else {
		o.osc.mode = obsOSCSkip
	}
}

func (o *outputObserver) osc5113Byte(c byte) {
	k := &o.osc.k5113
	k.hasAny = true
	if c == ';' {
		k.commitField()
		return
	}
	if !k.inVal {
		if c == '=' {
			k.inVal = true
			return
		}
		if k.keyLen < len(k.key) {
			k.key[k.keyLen] = c
			k.keyLen++
		} else {
			k.key[0] = 0 // mark oversized key so it never matches ac/action/id
		}
		return
	}
	if k.interestingKey() && k.valLen < len(k.val) {
		k.val[k.valLen] = c
		k.valLen++
	}
}

func (k *kitty5113Packet) interestingKey() bool {
	name := k.key[:k.keyLen]
	return bytes.EqualFold(name, []byte("ac")) ||
		bytes.EqualFold(name, []byte("action")) ||
		bytes.EqualFold(name, []byte("id"))
}

func (k *kitty5113Packet) commitField() {
	if k.inVal {
		name := k.key[:k.keyLen]
		val := string(k.val[:k.valLen])
		switch {
		case bytes.EqualFold(name, []byte("ac")), bytes.EqualFold(name, []byte("action")):
			k.action = strings.ToLower(val)
		case bytes.EqualFold(name, []byte("id")):
			k.id = val
		}
	}
	k.keyLen, k.inVal, k.valLen = 0, false, 0
}

func (o *outputObserver) finishOSC() {
	switch o.osc.mode {
	case obsOSC52Data:
		if o.osc.osc52Len != 1 || o.osc.osc52First != '?' {
			o.counts.OSC52Writes++
		}
	case obsOSC777Title, obsOSC777Done:
		if o.matchesClientTitle(o.osc.buf) {
			o.counts.SpoofedNotifications++
		}
	case obsOSC99Title:
		o.finishOSC99Title()
	case obsOSC99Finish:
		o.finishOSC99Pending(o.osc.osc99.id)
	case obsOSC9Text:
		if !conEmuOSC9(o.osc.buf) && o.matchesClientTitlePrefix(o.osc.buf) {
			o.counts.SpoofedNotifications++
		}
	case obsOSC1337File:
		o.counts.OSC1337Files++
	case obsOSC5113:
		o.finishOSC5113()
	default:
		// Unwatched or incomplete OSC string.
	}
	if cap(o.osc.buf) > 4096 {
		o.osc.buf = nil
	}
}

func (o *outputObserver) finishOSC99Title() {
	m := o.osc.osc99
	payload := o.osc.buf
	if m.encoded {
		payload = decodeBase64Lenient(payload)
	}
	if m.unfinished {
		if o.osc99Titles == nil {
			o.osc99Titles = map[string][]byte{}
		}
		if _, exists := o.osc99Titles[m.id]; exists || len(o.osc99Titles) < obsMaxOSC99IDs {
			cur := o.osc99Titles[m.id]
			if rem := obsMaxTitle - len(cur); rem > 0 {
				if len(payload) > rem {
					payload = payload[:rem]
				}
				o.osc99Titles[m.id] = append(cur, payload...)
			}
		}
		return
	}
	var full []byte
	if prev := o.osc99Titles[m.id]; len(prev) > 0 {
		full = append(append(full, prev...), payload...)
		delete(o.osc99Titles, m.id)
	} else {
		full = payload
	}
	if o.matchesClientTitle(full) {
		o.counts.SpoofedNotifications++
	}
}

func (o *outputObserver) finishOSC99Pending(id string) {
	prev := o.osc99Titles[id]
	delete(o.osc99Titles, id)
	if len(prev) > 0 && o.matchesClientTitle(prev) {
		o.counts.SpoofedNotifications++
	}
}

func (o *outputObserver) finishOSC5113() {
	k := &o.osc.k5113
	k.commitField()
	if !k.hasAny {
		return
	}
	if k.id == "" || k.action == "send" || k.action == "receive" {
		o.counts.KittyFileTransfers++
		o.remember5113ID(k.id)
		return
	}
	if !o.kitty5113IDs[k.id] {
		o.counts.KittyFileTransfers++
		o.remember5113ID(k.id)
	}
	if k.action == "finish" || k.action == "cancel" {
		delete(o.kitty5113IDs, k.id)
	}
}

func (o *outputObserver) remember5113ID(id string) {
	if id == "" {
		return
	}
	if o.kitty5113IDs == nil {
		o.kitty5113IDs = map[string]bool{}
	}
	if len(o.kitty5113IDs) < obsMax5113IDs {
		o.kitty5113IDs[id] = true
	}
}

func (o *outputObserver) matchesClientTitle(raw []byte) bool {
	if o.wantDisplay == "" || len(raw) == 0 {
		return false
	}
	norm := normalizeObservedTitle(string(raw))
	if norm == "" {
		return false
	}
	if strings.Contains(norm, o.wantDisplay) {
		return true
	}
	return o.wantName != "" && strings.Contains(norm, o.wantName)
}

func (o *outputObserver) matchesClientTitlePrefix(raw []byte) bool {
	if o.wantDisplay == "" || len(raw) == 0 {
		return false
	}
	norm := normalizeObservedTitle(string(raw))
	if norm == "" {
		return false
	}
	if hasTitlePrefix(norm, o.wantDisplay) {
		return true
	}
	return o.wantName != "" && hasTitlePrefix(norm, o.wantName)
}

func hasTitlePrefix(norm, want string) bool {
	rest, ok := strings.CutPrefix(norm, want)
	if !ok {
		return false
	}
	if rest == "" {
		return true
	}
	switch rest[0] {
	case ' ', ':', ';', '-', '|', '/', '(', '[':
		return true
	default:
		// Allow em/en dash or middle dot UTF-8 separators after the title.
		return strings.HasPrefix(rest, "·") || strings.HasPrefix(rest, "—") || strings.HasPrefix(rest, "–")
	}
}

func normalizeObservedTitle(s string) string {
	clean := CleanLine(s)
	if clean == "" {
		return ""
	}
	return strings.ToLower(strings.Join(strings.Fields(clean), " "))
}

func conEmuOSC9(raw []byte) bool {
	i := 0
	for i < len(raw) && raw[i] >= '0' && raw[i] <= '9' {
		i++
	}
	return i > 0 && (i == len(raw) || raw[i] == ';')
}

func decodeBase64Lenient(raw []byte) []byte {
	s := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, string(raw))
	if s == "" {
		return nil
	}
	if out, err := base64.StdEncoding.DecodeString(s); err == nil {
		return out
	}
	if out, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return out
	}
	return nil
}
