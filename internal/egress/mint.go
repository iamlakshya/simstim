package egress

import (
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

	"github.com/iamlakshya/simstim/internal/redact"
)

// ErrSecretMisuse signals that a guest sent a sentinel to a host it is not
// bound to, or sent a foreign credential on a bound host (identity pin,
// isolation spec 7.3).
var ErrSecretMisuse = errors.New("secret misuse")

// ErrMintCapacityExceeded signals that a bound-host response would exceed the
// registry's per-host or session-wide cap on retained minted credentials.
var ErrMintCapacityExceeded = errors.New("minted credential capacity exceeded")

const (
	// sentinelPrefix marks opaque in-memory sentinels generated for bound and
	// minted credentials. It intentionally never matches any pattern in
	// secrets-patterns.toml so repeated scans are idempotent.
	sentinelPrefix = "snt_"

	defaultMaxMintedPerHost = 256
	defaultMaxMintedTotal   = 1024
	defaultMaxMintedBytes   = 1 << 20 // 1 MiB of retained minted secret bytes
)

type mintValueKey struct {
	host string
	sum  [32]byte
}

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
	mu            sync.RWMutex
	patterns      []redact.Pattern
	bySentinel    map[string]*hostSecretEntry
	byHostHash    map[mintValueKey][]*hostSecretEntry
	knownByLen    []*hostSecretEntry // sorted descending by len(value)
	boundHosts    map[string]struct{}
	boundHeader   map[string]map[string]struct{} // host -> canonical pinned credential header names
	mintedPerHost map[string]int
	mintedTotal   int
	mintedBytes   int
	maxPerHost    int
	maxTotal      int
	maxBytes      int
}

// NewMintRegistry constructs a MintRegistry loaded with the embedded gitleaks
// credential patterns.
func NewMintRegistry() (*MintRegistry, error) {
	pats, err := redact.Patterns()
	if err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}
	return &MintRegistry{
		patterns:      pats,
		bySentinel:    map[string]*hostSecretEntry{},
		byHostHash:    map[mintValueKey][]*hostSecretEntry{},
		boundHosts:    map[string]struct{}{},
		boundHeader:   map[string]map[string]struct{}{},
		mintedPerHost: map[string]int{},
		maxPerHost:    defaultMaxMintedPerHost,
		maxTotal:      defaultMaxMintedTotal,
		maxBytes:      defaultMaxMintedBytes,
	}, nil
}

// RegisterBoundHost registers a bound credential for hosts in memory and
// returns its opaque sentinel. Calling RegisterBoundHost marks those hosts as
// bound so response echo replacement, minted credential scanning and identity
// pinning apply.
func (m *MintRegistry) RegisterBoundHost(hosts []string, name, header, format, value string) (string, error) {
	return m.RegisterBoundHostSentinel(hosts, name, header, format, value, "")
}

func validateBoundHosts(hosts []string) ([]string, error) {
	normHosts := make([]string, 0, len(hosts))
	for _, raw := range hosts {
		h, err := normalizeHost(raw)
		if err != nil {
			return nil, fmt.Errorf("egress mint: invalid bound host %q: %w", raw, err)
		}
		if !slices.Contains(normHosts, h) {
			normHosts = append(normHosts, h)
		}
	}
	return normHosts, nil
}

// RegisterBoundHostSentinel is like RegisterBoundHost but uses a caller-supplied
// sentinel placeholder when non-empty (falling back to a fresh random sentinel).
func (m *MintRegistry) RegisterBoundHostSentinel(hosts []string, name, header, format, value, sentinel string) (string, error) {
	if m == nil || value == "" || len(hosts) == 0 {
		return "", nil
	}
	normHosts, err := validateBoundHosts(hosts)
	if err != nil {
		return "", err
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
	if prev := m.bySentinel[sentinel]; prev != nil {
		m.retireEntryLocked(prev)
		delete(m.bySentinel, sentinel)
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
		m.addHostHashLocked(h, entry)
	}
	m.rebuildKnownLocked()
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
		addRedactEntry(out, snt, m.bySentinel[snt])
	}
	return out
}

// RedactMapFor returns secret name -> raw value pairs for only the supplied
// newly minted sentinels so callers can update Redactor incrementally.
func (m *MintRegistry) RedactMapFor(minted []MintedSecret) map[string]string {
	if m == nil || len(minted) == 0 {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]string, len(minted)*2)
	for _, ms := range minted {
		if e := m.bySentinel[ms.Sentinel]; e != nil {
			addRedactEntry(out, ms.Sentinel, e)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func addRedactEntry(out map[string]string, snt string, e *hostSecretEntry) {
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
			return "", secretMisuseError(
				fmt.Sprintf("sentinel for %s cannot be sent in URL to %s", e.name, host),
				"send the credential in an HTTP credential header instead of the URL",
			)
		}
	}

	// 2. Scan every header value and validate identity pinning before mutating
	//    r.Header so a failed check never leaves swapped raw secrets on r.
	type stagedHeaderSwap struct {
		hdrName string
		idx     int
		val     string
	}
	pinned := m.boundHeader[host]
	swappedName := ""
	var staged []stagedHeaderSwap
	for hdrName, vals := range r.Header {
		canon := http.CanonicalHeaderKey(hdrName)
		_, isPinned := pinned[canon]
		enforcePin := len(pinned) > 0 && (isPinned || isStandardCredentialHeader(canon))
		for i, v := range vals {
			newVal, foundName, ferr := m.checkAndSwapHeaderValueLocked(host, canon, v)
			if ferr != nil {
				return "", ferr
			}
			if foundName != "" {
				staged = append(staged, stagedHeaderSwap{hdrName: hdrName, idx: i, val: newVal})
				if swappedName == "" {
					swappedName = foundName
				}
				continue
			}
			if enforcePin && strings.TrimSpace(v) != "" {
				return "", secretMisuseError(
					fmt.Sprintf("foreign credential in %s header to bound host %s is refused", canon, host),
					"authenticate using the session's bound credential sentinel or remove the extra credential header",
				)
			}
		}
	}
	for _, sw := range staged {
		r.Header[sw.hdrName][sw.idx] = sw.val
	}
	return swappedName, nil
}

func secretMisuseError(detail, hint string) error {
	return fmt.Errorf("%w: %s. Try: %s", ErrSecretMisuse, detail, hint)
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
			return "", "", secretMisuseError(
				fmt.Sprintf("sentinel for %s sent to unbound host %s", e.name, host),
				"send this credential only to its bound host",
			)
		}
		if !isCredentialHeader(canonHeader, e.header) {
			return "", "", secretMisuseError(
				fmt.Sprintf("sentinel for %s sent in non-credential header %s", e.name, canonHeader),
				"send this credential in its expected HTTP credential header",
			)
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
	clear(m.byHostHash)
	m.knownByLen = nil
	clear(m.boundHosts)
	clear(m.boundHeader)
	clear(m.mintedPerHost)
	m.mintedTotal = 0
	m.mintedBytes = 0
}

func standardCredentialHeaderNames() []string {
	return []string{
		"Authorization",
		"X-Api-Key",
		"Api-Key",
		"Private-Token",
		"X-Auth-Token",
	}
}

func isStandardCredentialHeader(canonHeader string) bool {
	return slices.Contains(standardCredentialHeaderNames(), canonHeader)
}

func isCredentialHeader(canonHeader, boundHeader string) bool {
	if boundHeader != "" && canonHeader == boundHeader {
		return true
	}
	return isStandardCredentialHeader(canonHeader)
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
