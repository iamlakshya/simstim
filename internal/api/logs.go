package api

import (
	"encoding/json"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Feature and source constants for `logs` (DX 11, decision 0067).
const (
	FeatureLogs = "logs"

	LogSourceHolder     = "holder"
	LogSourceSupervisor = "supervisor"
	LogSourceSetup      = "setup"
)

// SessionLogEntry is one redacted entry merged from a session's host-side logs
// (holder.log, supervisor.log or setup.log). It never holds the agent's output.
type SessionLogEntry struct {
	Time    string            `json:"time,omitempty"`
	Source  string            `json:"source"`
	Level   string            `json:"level,omitempty"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
}

// SessionLogsArgs requests merged host-side logs for one session ("logs" or
// "logs.watch").
type SessionLogsArgs struct {
	ID     string `json:"id"`
	Since  string `json:"since,omitempty"` // RFC3339 timestamp or Go duration (e.g. "1h")
	Limit  int    `json:"limit,omitempty"`
	Follow bool   `json:"follow,omitempty"`
}

// SessionLogsResult is returned by a non-streaming `logs` request.
type SessionLogsResult struct {
	Session string            `json:"session"`
	Entries []SessionLogEntry `json:"entries"`
}

// ParseSessionLogLine parses one redacted line from holder.log, supervisor.log
// or setup.log into a structured SessionLogEntry and its parsed timestamp (zero
// when the line has no timestamp). Blank lines return ok=false.
func ParseSessionLogLine(source, raw string) (entry SessionLogEntry, ts time.Time, ok bool) {
	line := strings.TrimRight(raw, "\r\n")
	if strings.TrimSpace(line) == "" {
		return SessionLogEntry{}, time.Time{}, false
	}
	if e, parsed, matched := parseSlogTextLogLine(source, line); matched {
		return e, parsed, true
	}
	if strings.HasPrefix(strings.TrimSpace(line), "{") {
		if e, parsed, matched := parseJSONSessionLogLine(source, strings.TrimSpace(line)); matched {
			return e, parsed, true
		}
	}
	return parsePlainSessionLogLine(source, line)
}

func parseSlogTextLogLine(source, line string) (SessionLogEntry, time.Time, bool) {
	pairs, ok := scanLogfmtPairs(line)
	if !ok || len(pairs) == 0 {
		return SessionLogEntry{}, time.Time{}, false
	}
	e := SessionLogEntry{Source: source}
	var ts time.Time
	hasSlogKey := false
	for _, kv := range pairs {
		switch kv.key {
		case "time":
			if parsed, err := time.Parse(time.RFC3339Nano, kv.val); err == nil {
				ts = parsed.UTC()
				e.Time = kv.val
				hasSlogKey = true
			} else {
				addLogField(&e, kv.key, kv.val)
			}
		case "level":
			e.Level = strings.ToLower(strings.TrimSpace(kv.val))
			hasSlogKey = true
		case "msg":
			e.Message = kv.val
			hasSlogKey = true
		default:
			addLogField(&e, kv.key, kv.val)
		}
	}
	if !hasSlogKey {
		return SessionLogEntry{}, time.Time{}, false
	}
	return e, ts, true
}

func parseJSONSessionLogLine(source, line string) (SessionLogEntry, time.Time, bool) {
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || len(doc) == 0 {
		return SessionLogEntry{}, time.Time{}, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return SessionLogEntry{}, time.Time{}, false
	}
	e := SessionLogEntry{Source: source}
	var ts time.Time
	matched := false
	for _, tk := range []string{"time", "t"} {
		if raw, ok := doc[tk].(string); ok && raw != "" {
			if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
				ts = parsed.UTC()
				e.Time = raw
				matched = true
				delete(doc, tk)
				break
			}
		}
	}
	if lvl, ok := doc["level"].(string); ok && lvl != "" {
		e.Level = strings.ToLower(strings.TrimSpace(lvl))
		matched = true
		delete(doc, "level")
	}
	for _, mk := range []string{"msg", "message", "line"} {
		if msg, ok := doc[mk].(string); ok {
			e.Message = msg
			matched = true
			delete(doc, mk)
			break
		}
	}
	if !matched {
		return SessionLogEntry{}, time.Time{}, false
	}
	for _, k := range slices.Sorted(maps.Keys(doc)) {
		if v := formatJSONLogField(doc[k]); v != "" {
			addLogField(&e, k, v)
		}
	}
	return e, ts, true
}

func parsePlainSessionLogLine(source, line string) (SessionLogEntry, time.Time, bool) {
	trimmed := strings.TrimSpace(line)
	if first, rest, found := strings.Cut(trimmed, " "); found {
		if parsed, err := time.Parse(time.RFC3339Nano, first); err == nil {
			return SessionLogEntry{
				Time:    first,
				Source:  source,
				Message: strings.TrimSpace(rest),
			}, parsed.UTC(), true
		}
	}
	return SessionLogEntry{Source: source, Message: trimmed}, time.Time{}, true
}

type logfmtPair struct{ key, val string }

func scanLogfmtPairs(line string) ([]logfmtPair, bool) {
	var out []logfmtPair
	i, n := 0, len(line)
	for i < n {
		for i < n && line[i] == ' ' {
			i++
		}
		if i >= n {
			break
		}
		keyStart := i
		for i < n && line[i] != '=' && line[i] != ' ' {
			i++
		}
		if i >= n || line[i] != '=' || i == keyStart {
			return nil, false
		}
		key := line[keyStart:i]
		i++ // skip '='
		val, next, ok := scanLogfmtValue(line, i)
		if !ok {
			return nil, false
		}
		out = append(out, logfmtPair{key: key, val: val})
		i = next
	}
	return out, len(out) > 0
}

func scanLogfmtValue(line string, start int) (val string, next int, ok bool) {
	n := len(line)
	if start >= n {
		return "", start, true
	}
	if line[start] != '"' {
		end := start
		for end < n && line[end] != ' ' {
			end++
		}
		return line[start:end], end, true
	}
	i := start + 1
	for i < n {
		if line[i] == '\\' && i+1 < n {
			i += 2
			continue
		}
		if line[i] == '"' {
			unq, err := strconv.Unquote(line[start : i+1])
			if err != nil {
				return "", start, false
			}
			return unq, i + 1, true
		}
		i++
	}
	return "", start, false
}

func addLogField(e *SessionLogEntry, key, val string) {
	if e.Fields == nil {
		e.Fields = make(map[string]string)
	}
	e.Fields[key] = val
}

func formatJSONLogField(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		return string(b)
	}
}
