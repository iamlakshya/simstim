package egress

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// ErrSecretMisuse signals that a guest sent a sentinel to a host it is not
// bound to, or sent a foreign credential on a bound host (identity pin,
// isolation spec 7.3).
var ErrSecretMisuse = errors.New("secret misuse")

// sentinelPrefix marks opaque in-memory sentinels generated for bound and
// minted credentials. It intentionally never matches any pattern in
// secrets-patterns.toml so repeated scans are idempotent.
const sentinelPrefix = "snt_"

// MintedSecret records one credential-shaped string found in an upstream
// response from a bound host and replaced with an in-memory sentinel. It never
// contains the raw secret value.
type MintedSecret struct {
	PatternID string `json:"pattern_id"`
	Sentinel  string `json:"sentinel"`
}

type hostSecretEntry struct {
	name     string
	sentinel string
	header   string
	format   string
	hosts    map[string]struct{}
	value    []byte
	minted   bool
}

// MintRegistry holds host-bound credentials and dynamically minted response
// credentials in memory only (decision 0032, spec 7.3). Values are wiped with
// zeros when Close is called.
type MintRegistry struct {
	mu          sync.RWMutex
	patterns    []compiledSecretPattern
	bySentinel  map[string]*hostSecretEntry
	byHost      map[string][]*hostSecretEntry
	boundHosts  map[string]struct{}
	boundHeader map[string]map[string]struct{} // host -> canonical pinned credential header names
}

// NewMintRegistry constructs a MintRegistry loaded with the embedded gitleaks
// credential patterns.
func NewMintRegistry() (*MintRegistry, error) {
	pats, err := builtinSecretPatterns()
	if err != nil {
		return nil, err
	}
	return &MintRegistry{
		patterns:    pats,
		bySentinel:  map[string]*hostSecretEntry{},
		byHost:      map[string][]*hostSecretEntry{},
		boundHosts:  map[string]struct{}{},
		boundHeader: map[string]map[string]struct{}{},
	}, nil
}

// RegisterBoundHost registers a bound credential for hosts in memory and
// returns its opaque sentinel. Calling RegisterBoundHost marks those hosts as
// bound so response echo replacement, minted credential scanning and identity
// pinning apply.
func (m *MintRegistry) RegisterBoundHost(hosts []string, name, header, format, value string) (string, error) {
	return m.RegisterBoundHostSentinel(hosts, name, header, format, value, "")
}

// RegisterBoundHostSentinel is like RegisterBoundHost but uses a caller-supplied
// sentinel placeholder when non-empty (falling back to a fresh random sentinel).
func (m *MintRegistry) RegisterBoundHostSentinel(hosts []string, name, header, format, value, sentinel string) (string, error) {
	if m == nil || value == "" || len(hosts) == 0 {
		return "", nil
	}
	normHosts := make([]string, 0, len(hosts))
	for _, raw := range hosts {
		h, err := normalizeHost(raw)
		if err != nil {
			return "", fmt.Errorf("egress mint: invalid bound host %q: %w", raw, err)
		}
		if !slices.Contains(normHosts, h) {
			normHosts = append(normHosts, h)
		}
	}
	canonHdr := ""
	if strings.TrimSpace(header) != "" {
		canonHdr = http.CanonicalHeaderKey(strings.TrimSpace(header))
	}
	if format == "" {
		format = "{value}"
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.TrimSpace(sentinel) == "" {
		sentinel = newOpaqueSentinel()
	}
	hostSet := make(map[string]struct{}, len(normHosts))
	for _, h := range normHosts {
		hostSet[h] = struct{}{}
		m.boundHosts[h] = struct{}{}
		if canonHdr != "" {
			if m.boundHeader[h] == nil {
				m.boundHeader[h] = map[string]struct{}{}
			}
			m.boundHeader[h][canonHdr] = struct{}{}
		}
	}
	entry := &hostSecretEntry{
		name:     name,
		sentinel: sentinel,
		header:   canonHdr,
		format:   format,
		hosts:    hostSet,
		value:    []byte(value),
	}
	m.bySentinel[sentinel] = entry
	for _, h := range normHosts {
		m.byHost[h] = append(m.byHost[h], entry)
	}
	return sentinel, nil
}

// MarkBoundHost marks host as a bound host even when its secret lives on a
// gateway route rather than an intercepted sentinel header.
func (m *MintRegistry) MarkBoundHost(rawHost string) {
	if m == nil {
		return
	}
	h, err := normalizeHost(rawHost)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.boundHosts[h] = struct{}{}
	m.mu.Unlock()
}

// HasBoundHost reports whether host has a bound secret or minted credential.
func (m *MintRegistry) HasBoundHost(rawHost string) bool {
	if m == nil {
		return false
	}
	h, err := normalizeHost(rawHost)
	if err != nil {
		return false
	}
	m.mu.RLock()
	_, ok := m.boundHosts[h]
	m.mu.RUnlock()
	return ok
}

// BoundHosts returns a sorted snapshot of all hosts currently marked bound.
func (m *MintRegistry) BoundHosts() []string {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	out := make([]string, 0, len(m.boundHosts))
	for h := range m.boundHosts {
		out = append(out, h)
	}
	m.mu.RUnlock()
	slices.Sort(out)
	return out
}

// RedactMap returns secret name -> raw value pairs for registering with
// Redactor so audit paths never log bound or minted secret values or sentinels.
func (m *MintRegistry) RedactMap() map[string]string {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.bySentinel) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m.bySentinel))
	for snt := range m.bySentinel {
		keys = append(keys, snt)
	}
	slices.Sort(keys)
	out := make(map[string]string, len(keys)*2)
	for _, snt := range keys {
		e := m.bySentinel[snt]
		label := e.name
		if label == "" {
			label = "MINTED"
		}
		sum := sha256.Sum256([]byte(snt))
		tag := hex.EncodeToString(sum[:6])
		if len(e.value) > 0 {
			out[label+"_"+tag] = string(e.value)
		}
		out[label+"_SNT_"+tag] = snt
	}
	return out
}

// SwapRequestCredentials enforces sentinel tripwires and identity pinning on r,
// and swaps any bound or minted sentinel in credential headers for host with
// its in-memory real secret value.
func (m *MintRegistry) SwapRequestCredentials(rawHost string, r *http.Request) (secretName string, err error) {
	if m == nil || r == nil {
		return "", nil
	}
	host, herr := normalizeHost(rawHost)
	if herr != nil {
		return "", nil
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.bySentinel) == 0 {
		return "", nil
	}

	// 1. Tripwire: any sentinel in the URL path or query is refused everywhere
	//    (secrets belong in credential headers only, spec 7.3).
	urlCheck := r.URL.Path + "?" + r.URL.RawQuery
	for snt, e := range m.bySentinel {
		if strings.Contains(urlCheck, snt) {
			return "", fmt.Errorf("%w: sentinel for %s cannot be sent in URL to %s", ErrSecretMisuse, e.name, host)
		}
	}

	// 2. Scan every header for sentinels: refuse foreign-host sentinels and
	//    non-credential headers, and swap matching sentinels on their bound host.
	swappedName := ""
	for hdrName, vals := range r.Header {
		canon := http.CanonicalHeaderKey(hdrName)
		for i, v := range vals {
			newVal, foundName, ferr := m.checkAndSwapHeaderValueLocked(host, canon, v)
			if ferr != nil {
				return "", ferr
			}
			if foundName != "" {
				r.Header[hdrName][i] = newVal
				if swappedName == "" {
					swappedName = foundName
				}
			}
		}
	}

	// 3. Identity pin: if host has pinned credential headers and the guest sent
	//    one of those headers without using a registered sentinel, refuse it.
	if pinned := m.boundHeader[host]; len(pinned) > 0 && swappedName == "" {
		for hdr := range pinned {
			if strings.TrimSpace(r.Header.Get(hdr)) != "" {
				return "", fmt.Errorf("%w: foreign credential in %s header to bound host %s is refused", ErrSecretMisuse, hdr, host)
			}
		}
	}
	return swappedName, nil
}

func (m *MintRegistry) checkAndSwapHeaderValueLocked(host, canonHeader, val string) (newVal, secretName string, err error) {
	// Check raw header value and decoded HTTP Basic credentials (for git over HTTPS).
	decodedBasic := ""
	isBasic := false
	if rest, ok := cutPrefixFold(val, "Basic "); ok {
		if raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(rest)); derr == nil {
			decodedBasic = string(raw)
			isBasic = true
		}
	}

	out := val
	outBasic := decodedBasic
	for snt, e := range m.bySentinel {
		inRaw := strings.Contains(out, snt)
		inBasic := isBasic && strings.Contains(outBasic, snt)
		if !inRaw && !inBasic {
			continue
		}
		if _, allowedHost := e.hosts[host]; !allowedHost {
			return "", "", fmt.Errorf("%w: sentinel for %s sent to unbound host %s", ErrSecretMisuse, e.name, host)
		}
		if !isCredentialHeader(canonHeader, e.header) {
			return "", "", fmt.Errorf("%w: sentinel for %s sent in non-credential header %s", ErrSecretMisuse, e.name, canonHeader)
		}
		realVal := string(e.value)
		if inRaw {
			out = strings.ReplaceAll(out, snt, realVal)
		}
		if inBasic {
			outBasic = strings.ReplaceAll(outBasic, snt, realVal)
		}
		if secretName == "" {
			secretName = e.name
		}
	}
	if secretName == "" {
		return val, "", nil
	}
	if isBasic && outBasic != decodedBasic {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(outBasic)), secretName, nil
	}
	return out, secretName, nil
}

// ScanAndMintResponse inspects an upstream response body from a bound host,
// replacing echoes of known bound secrets with their sentinels and replacing
// any newly observed credential-shaped strings (from rules/secrets-patterns.toml)
// with fresh opaque sentinels registered in memory for rawHost (spec 7.3).
func (m *MintRegistry) ScanAndMintResponse(rawHost string, body []byte) (out []byte, echoes int, minted []MintedSecret) {
	if m == nil || len(body) == 0 {
		return body, 0, nil
	}
	host, err := normalizeHost(rawHost)
	if err != nil {
		return body, 0, nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.boundHosts[host]; !ok {
		return body, 0, nil
	}

	cur := body
	changed := false

	// 1. Replace echoes of known secret values (longest first) with their sentinels.
	known := make([]*hostSecretEntry, 0, len(m.bySentinel))
	for _, e := range m.bySentinel {
		if len(e.value) > 0 {
			known = append(known, e)
		}
	}
	slices.SortFunc(known, func(a, b *hostSecretEntry) int {
		return len(b.value) - len(a.value)
	})
	for _, e := range known {
		if bytes.Contains(cur, e.value) {
			cur = bytes.ReplaceAll(cur, e.value, []byte(e.sentinel))
			echoes++
			changed = true
		}
	}

	// 2. Scan for newly minted credential-shaped strings using gitleaks patterns.
	for _, pat := range m.patterns {
		locs := pat.re.FindAllIndex(cur, -1)
		if len(locs) == 0 {
			continue
		}
		var buf bytes.Buffer
		last := 0
		for _, loc := range locs {
			buf.Write(cur[last:loc[0]])
			matched := cur[loc[0]:loc[1]]
			if bytes.HasPrefix(matched, []byte(sentinelPrefix)) {
				buf.Write(matched)
				last = loc[1]
				continue
			}
			snt, isNew := m.registerMintedLocked(host, pat.id, matched)
			buf.WriteString(snt)
			if isNew {
				minted = append(minted, MintedSecret{PatternID: pat.id, Sentinel: snt})
			}
			changed = true
			last = loc[1]
		}
		buf.Write(cur[last:])
		cur = buf.Bytes()
	}

	if !changed {
		return body, 0, nil
	}
	return cur, echoes, minted
}

func (m *MintRegistry) registerMintedLocked(host, patternID string, rawVal []byte) (sentinel string, isNew bool) {
	// Reuse existing sentinel if this exact value was already registered for host.
	for _, e := range m.byHost[host] {
		if bytes.Equal(e.value, rawVal) {
			return e.sentinel, false
		}
	}
	snt := newOpaqueSentinel()
	valCopy := make([]byte, len(rawVal))
	copy(valCopy, rawVal)
	entry := &hostSecretEntry{
		name:     "minted:" + patternID,
		sentinel: snt,
		hosts:    map[string]struct{}{host: {}},
		value:    valCopy,
		minted:   true,
	}
	m.bySentinel[snt] = entry
	m.byHost[host] = append(m.byHost[host], entry)
	return snt, true
}

// Sentinels returns a map from secret or minted-pattern name to opaque
// sentinel token currently registered in memory. Real secret values are never
// returned (isolation spec 21.3 step 5).
func (m *MintRegistry) Sentinels() map[string]string {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.bySentinel) == 0 {
		return nil
	}
	out := make(map[string]string, len(m.bySentinel))
	for snt, e := range m.bySentinel {
		if snt == "" {
			continue
		}
		label := e.name
		if label == "" {
			label = "sentinel"
		}
		// Keep unique keys if multiple minted tokens share a pattern name.
		if _, dup := out[label]; dup {
			label = label + ":" + snt[:min(12, len(snt))]
		}
		out[label] = snt
	}
	return out
}

// Close zeros every stored secret value in memory and clears the registry.
func (m *MintRegistry) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, e := range m.bySentinel {
		clear(e.value)
		delete(m.bySentinel, k)
	}
	clear(m.byHost)
	clear(m.boundHosts)
	clear(m.boundHeader)
}

func isCredentialHeader(canonHeader, boundHeader string) bool {
	if boundHeader != "" && canonHeader == boundHeader {
		return true
	}
	switch canonHeader {
	case "Authorization", "X-Api-Key", "Api-Key", "Private-Token", "X-Auth-Token":
		return true
	}
	return false
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return "", false
}

func newOpaqueSentinel() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return sentinelPrefix + hex.EncodeToString(b[:])
}
