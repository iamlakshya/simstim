package host

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/redact"
)

const (
	maxSessionLogEntries     = 5000
	maxSessionLogFileBytes   = 4 << 20
	maxSessionLogLineBytes   = 64 << 10
	maxSessionLogRedactBytes = api.DebugReadMax
	oversizedLogLineNotice   = "[log line omitted: exceeds 1 MiB redaction limit]"
)

type sessionLogSource struct {
	name  string
	path  string
	order int
}

type mergedLogRecord struct {
	entry    api.SessionLogEntry
	sortTime time.Time
	srcOrder int
	seq      int
}

// handleSessionLogs serves the non-streaming `logs` bridge op by reading and
// merging holder.log, supervisor.log and setup.log on the host, redacted with
// the same rules as debug bundles (DX 11, decision 0067). It never reads the
// agent's terminal output.
func (b *bridge) handleSessionLogs(req proto.Request) {
	args, m, since, err := parseSessionLogsRequest(req.Args)
	if err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	sources := sessionLogSources(m)
	secrets, err := sessionHostSecrets(m)
	if err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	defer redact.ClearRules(secrets)
	entries, _, err := readSessionLogEntries(sources, secrets, since, args.Limit)
	if err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	if err := redactEntriesWithSupervisor(m, entries); err != nil {
		b.reply(req.ID, nil, err)
		return
	}
	capSessionLogEntries(entries)
	entries = trimEntriesToFrameBudget(entries, proto.MaxFrame-(128<<10))
	b.reply(req.ID, api.SessionLogsResult{Session: m.ID, Entries: entries}, nil)
}

// serveSessionLogsWatch serves the streaming `logs.watch` bridge op over
// internal/link (KindEvents), emitting existing merged entries first and then
// streaming newly appended redacted lines as files change (DX 11, 0067).
func (b *bridge) serveSessionLogsWatch(ctx context.Context, req proto.Request, r *bufio.Reader, out io.Writer) bool {
	if err := CheckCaller(); err != nil {
		b.reply(req.ID, nil, err)
		return false
	}
	args, m, since, err := parseSessionLogsRequest(req.Args)
	if err != nil {
		b.reply(req.ID, nil, err)
		return false
	}
	sources := sessionLogSources(m)
	secrets, err := sessionHostSecrets(m)
	if err != nil {
		b.reply(req.ID, nil, err)
		return false
	}
	defer redact.ClearRules(secrets)
	entries, states, err := readSessionLogEntries(sources, secrets, since, args.Limit)
	if err != nil {
		b.reply(req.ID, nil, err)
		return false
	}
	defer closeSessionLogTails(states)
	if err := redactEntriesWithSupervisor(m, entries); err != nil { //nolint:contextcheck // supervisor check uses bounded internal timeouts
		b.reply(req.ID, nil, err)
		return false
	}
	capSessionLogEntries(entries)
	dirs := make([]string, 0, len(sources))
	for _, src := range sources {
		dirs = append(dirs, filepath.Dir(src.path))
	}
	emitSnapshot := func(st *link.Stream) error {
		for _, e := range entries {
			if err := writeSessionLogFrame(st, e); err != nil {
				return err
			}
		}
		return nil
	}
	onChange := func(fctx context.Context, st *link.Stream) error {
		return drainSessionLogWatch(fctx, m, states, secrets, since, st)
	}
	return b.serveBridgeLinkStream(ctx, req.ID, args, r, out, emitSnapshot, args.Follow, dirs, onChange)
}

func drainSessionLogWatch(ctx context.Context, m *Manifest, states []*sessionLogTailState, secrets []redact.Rule, since time.Time, st *link.Stream) error {
	defer closeSessionLogTails(states)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch := make([]mergedLogRecord, 0, len(states))
		anyMore := false
		for _, state := range states {
			recs, more, err := state.drain(ctx, secrets, since)
			if err != nil {
				return err
			}
			if more {
				anyMore = true
			}
			batch = append(batch, recs...)
		}
		if err := emitSessionLogBatch(m, batch, st); err != nil { //nolint:contextcheck // supervisor redaction uses bounded internal timeouts
			return err
		}
		if !anyMore {
			return nil
		}
	}
}

func emitSessionLogBatch(m *Manifest, batch []mergedLogRecord, st *link.Stream) error {
	if len(batch) == 0 {
		return nil
	}
	sortMergedLogRecords(batch)
	followEntries := make([]api.SessionLogEntry, len(batch))
	for i, rec := range batch {
		followEntries[i] = rec.entry
	}
	if err := redactEntriesWithSupervisor(m, followEntries); err != nil {
		return err
	}
	capSessionLogEntries(followEntries)
	for _, e := range followEntries {
		if err := writeSessionLogFrame(st, e); err != nil {
			return err
		}
	}
	return nil
}

func parseSessionLogsRequest(raw json.RawMessage) (args api.SessionLogsArgs, m *Manifest, since time.Time, err error) {
	if err := json.Unmarshal(raw, &args); err != nil {
		return args, nil, time.Time{}, UserError("bad_request", "the logs request is not valid JSON", "Update the client.")
	}
	if !validID(args.ID) {
		return args, nil, time.Time{}, noSessionErr(args.ID)
	}
	m, err = LoadManifest(args.ID)
	if err != nil {
		return args, nil, time.Time{}, noSessionErr(args.ID)
	}
	since, err = parsePolicyLogSince(args.Since, time.Now().UTC())
	if err != nil {
		return args, nil, time.Time{}, err
	}
	return args, m, since, nil
}

func sessionLogSources(m *Manifest) []sessionLogSource {
	supID := m.ID
	if m.SandboxOf != "" && validID(m.SandboxOf) {
		supID = m.SandboxOf
	}
	return []sessionLogSource{
		{name: api.LogSourceHolder, path: paths.HolderLog(m.ID), order: 0},
		{name: api.LogSourceSupervisor, path: paths.SupervisorLog(supID), order: 1},
		{name: api.LogSourceSetup, path: paths.SetupLog(m.ID), order: 2},
	}
}

type sessionLogTailState struct {
	src      sessionLogSource
	tail     boundedFileTailer
	lastTime time.Time
}

func closeSessionLogTails(states []*sessionLogTailState) {
	for _, state := range states {
		if state != nil {
			_ = state.tail.Close()
		}
	}
}

func readSessionLogEntries(sources []sessionLogSource, secrets []redact.Rule, since time.Time, limit int) ([]api.SessionLogEntry, []*sessionLogTailState, error) {
	if limit <= 0 || limit > maxSessionLogEntries {
		limit = maxSessionLogEntries
	}
	var merged []mergedLogRecord
	states := make([]*sessionLogTailState, 0, len(sources))
	for _, src := range sources {
		seq := 0
		var lastTime time.Time
		recs, lt, _, _, err := readSessionLogFile(src.path+".1", src, secrets, since, lastTime, &seq)
		if err != nil {
			return nil, nil, err
		}
		merged = append(merged, recs...)
		lastTime = lt

		recs, lt, offset, inode, err := readSessionLogFile(src.path, src, secrets, since, lastTime, &seq)
		if err != nil {
			return nil, nil, err
		}
		merged = append(merged, recs...)
		states = append(states, &sessionLogTailState{
			src: src,
			tail: boundedFileTailer{
				path:          src.path,
				offset:        offset,
				inode:         inode,
				maxChunkBytes: 256 << 10,
				maxLineBytes:  maxSessionLogRedactBytes,
			},
			lastTime: lt,
		})
	}
	sortMergedLogRecords(merged)
	if len(merged) > limit {
		merged = merged[len(merged)-limit:]
	}
	entries := make([]api.SessionLogEntry, len(merged))
	for i, r := range merged {
		entries[i] = r.entry
	}
	return entries, states, nil
}

func readSessionLogFile(path string, src sessionLogSource, secrets []redact.Rule, since, lastTime time.Time, seq *int) (recs []mergedLogRecord, outTime time.Time, offset int64, inode uint64, err error) {
	f, err := diag.OpenPlain(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Missing log files (such as supervisor.log on an unwalled session
			// or setup.log when no setup ran) contribute no entries.
			return nil, lastTime, 0, 0, nil
		}
		return nil, lastTime, 0, 0, fmt.Errorf("read %s log: %w", src.name, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, lastTime, 0, 0, fmt.Errorf("stat %s log: %w", src.name, err)
	}
	inode = fileInode(fi)
	fallbackTime := fi.ModTime().UTC()
	outTime = lastTime
	r := bufio.NewReaderSize(io.LimitReader(f, maxSessionLogFileBytes), 64<<10)
	for {
		line, complete, oversized, rawLen, rerr := readBoundedLine(r, maxSessionLogRedactBytes)
		if rawLen > 0 {
			if !complete {
				// Partial trailing line not finished yet; leave offset before it.
				break
			}
			offset += rawLen
			if oversized {
				line = []byte(oversizedLogLineNotice + "\n")
			}
			if rec, nextTime, ok := decodeSessionLogLine(line, src, secrets, since, outTime, fallbackTime, seq); ok {
				recs = append(recs, rec)
				outTime = nextTime
			} else if !nextTime.IsZero() {
				outTime = nextTime
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return nil, outTime, offset, inode, fmt.Errorf("read %s log: %w", src.name, rerr)
		}
	}
	return recs, outTime, offset, inode, nil
}

func decodeSessionLogLine(raw []byte, src sessionLogSource, secrets []redact.Rule, since, lastTime, fallbackTime time.Time, seq *int) (mergedLogRecord, time.Time, bool) {
	if len(raw) > maxSessionLogRedactBytes {
		raw = []byte(oversizedLogLineNotice)
	}
	redacted, _ := replaceSecrets(raw, secrets)
	entry, ts, ok := api.ParseSessionLogLine(src.name, string(redacted))
	if !ok {
		return mergedLogRecord{}, lastTime, false
	}
	sortTime := ts
	if sortTime.IsZero() {
		if !lastTime.IsZero() {
			sortTime = lastTime
		} else {
			sortTime = fallbackTime
		}
	}
	nextTime := lastTime
	if !ts.IsZero() {
		nextTime = ts
	}
	if !since.IsZero() && !sortTime.IsZero() && sortTime.Before(since) {
		return mergedLogRecord{}, nextTime, false
	}
	*seq++
	return mergedLogRecord{
		entry:    entry,
		sortTime: sortTime,
		srcOrder: src.order,
		seq:      *seq,
	}, nextTime, true
}

// capSessionLogEntries shortens already-redacted entry messages and field
// values to maxSessionLogLineBytes so truncation can never split a secret
// before host or supervisor redaction runs.
func capSessionLogEntries(entries []api.SessionLogEntry) {
	for i := range entries {
		entry := &entries[i]
		if len(entry.Message) > maxSessionLogLineBytes {
			entry.Message = entry.Message[:maxSessionLogLineBytes]
		}
		for k, v := range entry.Fields {
			if len(v) > maxSessionLogLineBytes {
				entry.Fields[k] = v[:maxSessionLogLineBytes]
			}
		}
	}
}

func sortMergedLogRecords(recs []mergedLogRecord) {
	slices.SortStableFunc(recs, func(a, b mergedLogRecord) int {
		if c := a.sortTime.Compare(b.sortTime); c != 0 {
			return c
		}
		if c := cmp.Compare(a.srcOrder, b.srcOrder); c != 0 {
			return c
		}
		return cmp.Compare(a.seq, b.seq)
	})
}

// trimEntriesToFrameBudget keeps the newest suffix of entries whose JSON
// representation fits within budget bytes so non-streaming log responses stay
// well below proto.MaxFrame.
func trimEntriesToFrameBudget[T any](entries []T, budget int) []T {
	if len(entries) == 0 || budget <= 0 {
		return entries
	}
	used := 2 // JSON array brackets
	start := len(entries)
	for i := len(entries) - 1; i >= 0; i-- {
		raw, err := json.Marshal(entries[i])
		if err != nil {
			continue
		}
		need := len(raw) + 1
		if used+need > budget {
			break
		}
		used += need
		start = i
	}
	if start == 0 {
		return entries
	}
	return slices.Clone(entries[start:])
}

func (s *sessionLogTailState) drain(ctx context.Context, secrets []redact.Rule, since time.Time) ([]mergedLogRecord, bool, error) {
	var recs []mergedLogRecord
	seq := 0
	more, err := s.tail.drain(ctx, func(line []byte, oversized bool, fi os.FileInfo) error {
		if oversized {
			line = []byte(oversizedLogLineNotice + "\n")
		}
		fallbackTime := fi.ModTime().UTC()
		if rec, nextTime, ok := decodeSessionLogLine(line, s.src, secrets, since, s.lastTime, fallbackTime, &seq); ok {
			recs = append(recs, rec)
			s.lastTime = nextTime
		} else if !nextTime.IsZero() {
			s.lastTime = nextTime
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return recs, more, nil
}

func writeSessionLogFrame(st *link.Stream, e api.SessionLogEntry) error {
	raw, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode session log frame: %w", err)
	}
	if _, err := st.Write(append(raw, '\n')); err != nil {
		return fmt.Errorf("write session log frame: %w", err)
	}
	return nil
}
