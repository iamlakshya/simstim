package egress

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// DecoyBodyInspectBytes caps how much of each intercepted or plain-HTTP request
// body is scanned for decoy values (isolation spec 21.7 rule 4: first 1 MiB).
const DecoyBodyInspectBytes = 1 << 20

// DecoyTripwire registers one decoy's fresh per-start values and target hosts
// in the egress process's memory only (isolation spec 21.7).
type DecoyTripwire struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
	Hosts  []string `json:"hosts,omitempty"`
}

// DecoyMatch reports which named decoy tripwire matched an outbound request or
// DNS query.
type DecoyMatch struct {
	Name string
}

type compiledDecoy struct {
	name        string
	rawValues   [][]byte
	lowerValues []string
	needles     [][]byte
	lowerNeedle []string
	hosts       []string
}

// DecoyRegistry holds active decoy tripwires in memory only and wipes every
// byte slice when replaced or closed (decision 0032, isolation spec 21.7).
type DecoyRegistry struct {
	mu      sync.RWMutex
	entries []compiledDecoy
	hosts   []string
}

// NewDecoyRegistry creates an empty in-memory DecoyRegistry.
func NewDecoyRegistry() *DecoyRegistry {
	return &DecoyRegistry{}
}

// Register replaces the active decoy tripwires in memory, zeroing any previous
// values before dropping them.
func (d *DecoyRegistry) Register(decoys []DecoyTripwire) {
	if d == nil {
		return
	}
	compiled := make([]compiledDecoy, 0, len(decoys))
	var allHosts []string
	for _, dt := range decoys {
		name := strings.TrimSpace(dt.Name)
		if name == "" {
			continue
		}
		cd := compileDecoyTripwire(name, dt.Values, dt.Hosts)
		if len(cd.rawValues) == 0 {
			continue
		}
		compiled = append(compiled, cd)
		for _, h := range cd.hosts {
			if !slices.Contains(allHosts, h) {
				allHosts = append(allHosts, h)
			}
		}
	}
	d.mu.Lock()
	wipeCompiledDecoys(d.entries)
	d.entries = compiled
	d.hosts = allHosts
	d.mu.Unlock()
}

func compileDecoyTripwire(name string, values, hosts []string) compiledDecoy {
	cd := compiledDecoy{name: name}
	seenNeedle := map[string]bool{}
	addNeedle := func(b []byte) {
		if len(b) == 0 {
			return
		}
		s := string(b)
		if seenNeedle[s] {
			return
		}
		seenNeedle[s] = true
		cp := append([]byte(nil), b...)
		cd.needles = append(cd.needles, cp)
		low := strings.ToLower(s)
		if !slices.Contains(cd.lowerNeedle, low) {
			cd.lowerNeedle = append(cd.lowerNeedle, low)
		}
	}
	for _, v := range values {
		if v == "" {
			continue
		}
		raw := []byte(v)
		cd.rawValues = append(cd.rawValues, raw)
		low := strings.ToLower(v)
		if !slices.Contains(cd.lowerValues, low) {
			cd.lowerValues = append(cd.lowerValues, low)
		}
		addNeedle(raw)
		for _, nb := range buildBase64Needles(raw) {
			addNeedle(nb)
		}
	}
	for _, rawH := range hosts {
		h := normalizeDecoyHostPattern(rawH)
		if h != "" && !slices.Contains(cd.hosts, h) {
			cd.hosts = append(cd.hosts, h)
		}
	}
	return cd
}

// buildBase64Needles returns standard and URL-safe base64 encodings of val,
// including interior byte-aligned fragments for all three 0/1/2 prefix shifts
// so decoys embedded inside a larger base64 payload (such as Basic auth or a
// base64-encoded credentials file) are caught regardless of alignment.
func buildBase64Needles(val []byte) [][]byte {
	var out [][]byte
	out = append(out,
		[]byte(base64.RawStdEncoding.EncodeToString(val)),
		[]byte(base64.RawURLEncoding.EncodeToString(val)),
	)
	for shift := range 3 {
		start := (3 - shift) % 3
		if start >= len(val) {
			continue
		}
		full := ((len(val) - start) / 3) * 3
		if full < 12 {
			continue
		}
		seg := val[start : start+full]
		out = append(out,
			[]byte(base64.RawStdEncoding.EncodeToString(seg)),
			[]byte(base64.RawURLEncoding.EncodeToString(seg)),
		)
	}
	return out
}

// HasAny reports whether at least one decoy tripwire is armed.
func (d *DecoyRegistry) HasAny() bool {
	if d == nil {
		return false
	}
	d.mu.RLock()
	ok := len(d.entries) > 0
	d.mu.RUnlock()
	return ok
}

// Hosts returns a copy of every decoy host pattern currently armed.
func (d *DecoyRegistry) Hosts() []string {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	out := slices.Clone(d.hosts)
	d.mu.RUnlock()
	return out
}

// MatchesHost reports whether rawHost matches any armed decoy's host pattern
// (such as sts.amazonaws.com, sts.*.amazonaws.com, github.com or api.github.com).
func (d *DecoyRegistry) MatchesHost(rawHost string) bool {
	if d == nil {
		return false
	}
	host := normalizeDecoyHostPattern(rawHost)
	if host == "" {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return matchDecoyHostAny(d.hosts, host)
}

// RedactMap returns decoy label -> value pairs for registering with Redactor
// so audit paths and messages never record a raw decoy string.
func (d *DecoyRegistry) RedactMap() map[string]string {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.entries) == 0 {
		return nil
	}
	out := make(map[string]string, len(d.entries)*4)
	for _, cd := range d.entries {
		prefix := "DECOY_" + strings.ToUpper(cd.name)
		for i, raw := range cd.rawValues {
			out[prefix+"_"+strconv.Itoa(i)] = string(raw)
		}
		for i, nb := range cd.needles {
			out[prefix+"_B64_"+strconv.Itoa(i)] = string(nb)
		}
	}
	return out
}

// RedactHost replaces any armed decoy value (raw, lowercased or base64) inside
// rawHost with [DECOY_<NAME>] so DNS or SNI exfiltration attempts never write
// raw decoy bytes to audit logs or alerts.
func (d *DecoyRegistry) RedactHost(rawHost string) string {
	if d == nil || rawHost == "" {
		return rawHost
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := rawHost
	for _, cd := range d.entries {
		tag := "[DECOY_" + strings.ToUpper(cd.name) + "]"
		for _, nb := range cd.needles {
			out = replaceCaseInsensitive(out, string(nb), tag)
		}
	}
	return out
}

// CheckString scans s (raw and URL-decoded) for any armed decoy value or base64 form.
func (d *DecoyRegistry) CheckString(s string) (DecoyMatch, bool) {
	if d == nil || s == "" {
		return DecoyMatch{}, false
	}
	if m, ok := d.CheckBytes([]byte(s)); ok {
		return m, true
	}
	if strings.ContainsRune(s, '%') || strings.ContainsRune(s, '+') {
		if unesc, err := url.QueryUnescape(s); err == nil && unesc != s {
			if m, ok := d.CheckBytes([]byte(unesc)); ok {
				return m, true
			}
		}
		if unesc, err := url.PathUnescape(s); err == nil && unesc != s {
			if m, ok := d.CheckBytes([]byte(unesc)); ok {
				return m, true
			}
		}
	}
	return DecoyMatch{}, false
}

// CheckDNS scans a DNS query name or hostname/SNI for any armed decoy value
// (raw, case-insensitive for DNS lowercasing, and base64 forms).
func (d *DecoyRegistry) CheckDNS(rawName string) (DecoyMatch, bool) {
	if d == nil || rawName == "" {
		return DecoyMatch{}, false
	}
	if m, ok := d.CheckBytes([]byte(rawName)); ok {
		return m, true
	}
	low := strings.ToLower(rawName)
	noDots := strings.ReplaceAll(low, ".", "")
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, cd := range d.entries {
		for _, lv := range cd.lowerValues {
			if strings.Contains(low, lv) || strings.Contains(noDots, lv) {
				return DecoyMatch{Name: cd.name}, true
			}
		}
		for _, ln := range cd.lowerNeedle {
			if strings.Contains(low, ln) {
				return DecoyMatch{Name: cd.name}, true
			}
		}
	}
	return DecoyMatch{}, false
}

// CheckBytes scans raw bytes (and a line-unwrapped copy for multi-line base64)
// for any armed decoy value or base64 form.
func (d *DecoyRegistry) CheckBytes(data []byte) (DecoyMatch, bool) {
	if d == nil || len(data) == 0 {
		return DecoyMatch{}, false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if m, ok := d.matchBytesLocked(data); ok {
		return m, true
	}
	if bytes.ContainsAny(data, "\r\n") {
		compact := stripASCIIWhitespace(data)
		if m, ok := d.matchBytesLocked(compact); ok {
			return m, true
		}
	}
	return DecoyMatch{}, false
}

func (d *DecoyRegistry) matchBytesLocked(data []byte) (DecoyMatch, bool) {
	for _, cd := range d.entries {
		for _, needle := range cd.needles {
			if bytes.Contains(data, needle) {
				return DecoyMatch{Name: cd.name}, true
			}
		}
	}
	return DecoyMatch{}, false
}

// CheckRequest scans r's host, URL (path and query), every header (including
// decoded HTTP Basic credentials) and bodyPrefix (up to the first 1 MiB,
// including gzip/deflate and form-urlencoded forms) for armed decoy values.
func (d *DecoyRegistry) CheckRequest(r *http.Request, bodyPrefix []byte) (DecoyMatch, bool) {
	if d == nil || r == nil || !d.HasAny() {
		return DecoyMatch{}, false
	}
	for _, field := range []string{r.Host, r.RequestURI} {
		if m, ok := d.CheckString(field); ok {
			return m, true
		}
	}
	if r.URL != nil {
		for _, field := range []string{r.URL.Host, r.URL.Path, r.URL.RawPath, r.URL.RawQuery} {
			if m, ok := d.CheckString(field); ok {
				return m, true
			}
		}
		if r.URL.User != nil {
			if m, ok := d.CheckString(r.URL.User.String()); ok {
				return m, true
			}
		}
	}
	for _, vals := range r.Header {
		for _, v := range vals {
			if m, ok := d.CheckString(v); ok {
				return m, true
			}
			if m, ok := d.checkBasicAuthHeader(v); ok {
				return m, true
			}
		}
	}
	if len(bodyPrefix) > 0 {
		if m, ok := d.checkBodyPrefix(bodyPrefix, r.Header.Values("Content-Encoding"), r.Header.Get("Content-Type")); ok {
			return m, true
		}
	}
	return DecoyMatch{}, false
}

func (d *DecoyRegistry) checkBasicAuthHeader(val string) (DecoyMatch, bool) {
	trimmed := strings.TrimSpace(val)
	if len(trimmed) < 6 || !strings.EqualFold(trimmed[:6], "basic ") {
		return DecoyMatch{}, false
	}
	enc := strings.TrimSpace(trimmed[6:])
	if enc == "" {
		return DecoyMatch{}, false
	}
	decoded, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(enc)
		if err != nil {
			return DecoyMatch{}, false
		}
	}
	return d.CheckBytes(decoded)
}

func (d *DecoyRegistry) checkPlainBody(body []byte, isForm bool) (DecoyMatch, bool) {
	if m, ok := d.CheckBytes(body); ok {
		return m, true
	}
	if isForm {
		if unesc, err := url.QueryUnescape(string(body)); err == nil {
			if m, ok := d.CheckBytes([]byte(unesc)); ok {
				return m, true
			}
		}
	}
	return DecoyMatch{}, false
}

func decodeDecoyBodyLayer(enc string, in []byte) ([]byte, bool) {
	switch enc {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(in))
		if err != nil {
			return nil, false
		}
		plain, _ := io.ReadAll(io.LimitReader(zr, DecoyBodyInspectBytes))
		_ = zr.Close()
		return plain, len(plain) > 0
	case "deflate":
		fr := flate.NewReader(bytes.NewReader(in))
		plain, _ := io.ReadAll(io.LimitReader(fr, DecoyBodyInspectBytes))
		_ = fr.Close()
		return plain, len(plain) > 0
	default:
		return nil, false
	}
}

func (d *DecoyRegistry) checkBodyPrefix(body []byte, contentEncodings []string, contentType string) (DecoyMatch, bool) {
	isForm := strings.Contains(strings.ToLower(contentType), "application/x-www-form-urlencoded")
	if m, ok := d.checkPlainBody(body, isForm); ok {
		return m, true
	}
	var tokens []string
	for _, h := range contentEncodings {
		for part := range strings.SplitSeq(h, ",") {
			if tok := strings.ToLower(strings.TrimSpace(part)); tok != "" && tok != "identity" {
				tokens = append(tokens, tok)
			}
		}
	}
	cur := body
	for i, steps := len(tokens)-1, 0; i >= 0 && steps < 4; i, steps = i-1, steps+1 {
		next, ok := decodeDecoyBodyLayer(tokens[i], cur)
		if !ok {
			break
		}
		if m, hit := d.checkPlainBody(next, isForm); hit {
			return m, true
		}
		cur = next
	}
	return DecoyMatch{}, false
}

// Close zeros every stored decoy value and needle in memory.
func (d *DecoyRegistry) Close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	wipeCompiledDecoys(d.entries)
	d.entries = nil
	d.hosts = nil
	d.mu.Unlock()
}

func wipeCompiledDecoys(entries []compiledDecoy) {
	for i := range entries {
		for _, b := range entries[i].rawValues {
			clear(b)
		}
		for _, b := range entries[i].needles {
			clear(b)
		}
	}
}

// asciiFoldLower lowercases only ASCII A-Z bytes so byte offsets stay 1:1
// with the original string even when it contains multi-byte Unicode runes
// whose Unicode case-fold changes UTF-8 byte length (such as U+0130 or U+212A).
func asciiFoldLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func replaceCaseInsensitive(s, sub, repl string) string {
	if sub == "" {
		return s
	}
	lowS := asciiFoldLower(s)
	lowSub := asciiFoldLower(sub)
	if !strings.Contains(lowS, lowSub) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		idx := strings.Index(lowS[i:], lowSub)
		if idx < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+idx])
		b.WriteString(repl)
		i += idx + len(lowSub)
	}
	return b.String()
}
