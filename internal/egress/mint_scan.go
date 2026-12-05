package egress

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
)

// ScanAndMintResponse inspects an upstream response body from a bound host,
// replacing echoes of known bound secrets with their sentinels and replacing
// any newly observed credential-shaped strings (from rules/secrets-patterns.toml)
// with fresh opaque sentinels registered in memory for rawHost (spec 7.3).
//
// Responses that would exceed the per-host or session-wide minted credential
// count or byte cap fail closed with ErrMintCapacityExceeded after rolling back
// any entries minted earlier in the same response.
func (m *MintRegistry) ScanAndMintResponse(rawHost string, body []byte) (out []byte, echoes int, minted []MintedSecret, err error) {
	if m == nil || len(body) == 0 {
		return body, 0, nil, nil
	}
	host, herr := normalizeHost(rawHost)
	if herr != nil {
		return body, 0, nil, nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.boundHosts[host]; !ok {
		return body, 0, nil, nil
	}

	cur := body
	changed := false

	// 1. Replace echoes of known secret values (longest first) with their sentinels.
	for _, e := range m.knownByLen {
		if bytes.Contains(cur, e.value) {
			cur = bytes.ReplaceAll(cur, e.value, []byte(e.sentinel))
			echoes++
			changed = true
		}
	}

	// 2. Scan for newly minted credential-shaped strings using gitleaks patterns.
	var added []*hostSecretEntry
	for _, pat := range m.patterns {
		locs := pat.Re.FindAllIndex(cur, -1)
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
			snt, entry, rerr := m.registerMintedLocked(host, pat.ID, matched)
			if rerr != nil {
				m.rollbackMintedLocked(host, added)
				return nil, 0, nil, rerr
			}
			buf.WriteString(snt)
			if entry != nil {
				added = append(added, entry)
				minted = append(minted, MintedSecret{PatternID: pat.ID, Sentinel: snt})
			}
			changed = true
			last = loc[1]
		}
		buf.Write(cur[last:])
		cur = buf.Bytes()
	}

	if len(added) > 0 {
		m.rebuildKnownLocked()
	}
	if !changed {
		return body, 0, nil, nil
	}
	return cur, echoes, minted, nil
}

func (m *MintRegistry) registerMintedLocked(host, patternID string, rawVal []byte) (sentinel string, added *hostSecretEntry, err error) {
	// Reuse existing sentinel in O(1) if this exact value is already registered for host.
	if existing := m.findHostValueLocked(host, rawVal); existing != nil {
		return existing.sentinel, nil, nil
	}
	maxPerHost, maxTotal, maxBytes := m.mintLimitsLocked()
	if m.mintedPerHost[host]+1 > maxPerHost || m.mintedTotal+1 > maxTotal || m.mintedBytes+len(rawVal) > maxBytes {
		return "", nil, fmt.Errorf(
			"%w: bound host %s exceeded minted credential cap (%d per host, %d total, %d bytes). Try: avoid fetching large secret dumps from bound hosts or restart the session",
			ErrMintCapacityExceeded, host, maxPerHost, maxTotal, maxBytes,
		)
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
	m.addHostHashLocked(host, entry)
	m.mintedPerHost[host]++
	m.mintedTotal++
	m.mintedBytes += len(valCopy)
	return snt, entry, nil
}

func (m *MintRegistry) mintLimitsLocked() (perHost, total, totalBytes int) {
	perHost = m.maxPerHost
	if perHost <= 0 {
		perHost = defaultMaxMintedPerHost
	}
	total = m.maxTotal
	if total <= 0 {
		total = defaultMaxMintedTotal
	}
	totalBytes = m.maxBytes
	if totalBytes <= 0 {
		totalBytes = defaultMaxMintedBytes
	}
	return perHost, total, totalBytes
}

func (m *MintRegistry) rollbackMintedLocked(host string, added []*hostSecretEntry) {
	for _, e := range added {
		m.removeHostHashLocked(host, e)
		delete(m.bySentinel, e.sentinel)
		m.mintedPerHost[host]--
		if m.mintedPerHost[host] <= 0 {
			delete(m.mintedPerHost, host)
		}
		m.mintedTotal--
		m.mintedBytes -= len(e.value)
		clear(e.value)
	}
}

func (m *MintRegistry) retireEntryLocked(e *hostSecretEntry) {
	for h := range e.hosts {
		m.removeHostHashLocked(h, e)
		if e.minted {
			m.mintedPerHost[h]--
			if m.mintedPerHost[h] <= 0 {
				delete(m.mintedPerHost, h)
			}
		}
	}
	if e.minted {
		m.mintedTotal--
		m.mintedBytes -= len(e.value)
	}
	clear(e.value)
}

func (m *MintRegistry) removeHostHashLocked(host string, target *hostSecretEntry) {
	key := mintValueKey{host: host, sum: sha256.Sum256(target.value)}
	bucket := m.byHostHash[key]
	if len(bucket) == 0 {
		return
	}
	filtered := bucket[:0]
	for _, cur := range bucket {
		if cur != target {
			filtered = append(filtered, cur)
		}
	}
	if len(filtered) == 0 {
		delete(m.byHostHash, key)
		return
	}
	m.byHostHash[key] = filtered
}

func (m *MintRegistry) addHostHashLocked(host string, entry *hostSecretEntry) {
	key := mintValueKey{host: host, sum: sha256.Sum256(entry.value)}
	m.byHostHash[key] = append(m.byHostHash[key], entry)
}

func (m *MintRegistry) findHostValueLocked(host string, rawVal []byte) *hostSecretEntry {
	key := mintValueKey{host: host, sum: sha256.Sum256(rawVal)}
	for _, e := range m.byHostHash[key] {
		if bytes.Equal(e.value, rawVal) {
			return e
		}
	}
	return nil
}

func (m *MintRegistry) rebuildKnownLocked() {
	known := make([]*hostSecretEntry, 0, len(m.bySentinel))
	for _, e := range m.bySentinel {
		if len(e.value) > 0 {
			known = append(known, e)
		}
	}
	slices.SortFunc(known, func(a, b *hostSecretEntry) int {
		return len(b.value) - len(a.value)
	})
	m.knownByLen = known
}
