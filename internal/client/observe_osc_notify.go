package client

import (
	"encoding/base64"
	"slices"
	"strings"
)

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
		if _, exists := o.osc99Titles[m.id]; !exists {
			for len(o.osc99Titles) >= obsMaxOSC99IDs && len(o.osc99Order) > 0 {
				evict := o.osc99Order[0]
				o.osc99Order = o.osc99Order[1:]
				delete(o.osc99Titles, evict)
			}
			o.osc99Order = append(o.osc99Order, m.id)
			o.osc99Titles[m.id] = nil
		}
		cur := o.osc99Titles[m.id]
		if rem := obsMaxTitle - len(cur); rem > 0 {
			if len(payload) > rem {
				payload = payload[:rem]
			}
			o.osc99Titles[m.id] = append(cur, payload...)
		}
		return
	}
	var full []byte
	if prev, ok := o.osc99Titles[m.id]; ok {
		delete(o.osc99Titles, m.id)
		o.osc99Order = removeTrackedID(o.osc99Order, m.id)
		if len(prev) > 0 {
			full = append(append(full, prev...), payload...)
		} else {
			full = payload
		}
	} else {
		full = payload
	}
	if o.matchesClientTitle(full) {
		o.counts.SpoofedNotifications++
	}
}

func (o *outputObserver) finishOSC99Pending(id string) {
	prev, ok := o.osc99Titles[id]
	if ok {
		delete(o.osc99Titles, id)
		o.osc99Order = removeTrackedID(o.osc99Order, id)
	}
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
		if o.kitty5113IDs[k.id] {
			delete(o.kitty5113IDs, k.id)
			o.kitty5113Order = removeTrackedID(o.kitty5113Order, k.id)
		}
	}
}

func (o *outputObserver) remember5113ID(id string) {
	if id == "" {
		return
	}
	if o.kitty5113IDs == nil {
		o.kitty5113IDs = map[string]bool{}
	}
	if o.kitty5113IDs[id] {
		return
	}
	for len(o.kitty5113IDs) >= obsMax5113IDs && len(o.kitty5113Order) > 0 {
		evict := o.kitty5113Order[0]
		o.kitty5113Order = o.kitty5113Order[1:]
		delete(o.kitty5113IDs, evict)
	}
	o.kitty5113IDs[id] = true
	o.kitty5113Order = append(o.kitty5113Order, id)
}

func removeTrackedID(order []string, id string) []string {
	idx := slices.Index(order, id)
	if idx < 0 {
		return order
	}
	return slices.Delete(order, idx, idx+1)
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
