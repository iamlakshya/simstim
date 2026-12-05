package client

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"

	tomlv2 "github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
)

// ConfigPos is a 1-based line and column in a TOML file.
type ConfigPos struct {
	Line   int
	Column int
}

// FieldAlias records two different spellings that fold to the same known TOML
// key or table in one scope (e.g. "motion" and "Motion").
type FieldAlias struct {
	Table     string
	Canonical string
	First     string
	Second    string
	Pos       ConfigPos
}

// TOMLInspection holds AST positions and case-alias findings collected by
// walking go-toml/v2's parser without any custom TOML lexer.
type TOMLInspection struct {
	positions map[posKey]ConfigPos
	arrayPos  map[string][]ConfigPos
	Aliases   []FieldAlias
}

type posKey struct {
	arrayName string
	arrayIdx  int
	path      string
}

type aliasScope struct {
	arrayName string
	arrayIdx  int
	table     string
	canon     string
}

// Pos returns the recorded position for a top-level or nested key in
// config.toml (or a free-map entry using key parts).
func (ins *TOMLInspection) Pos(parts ...string) ConfigPos {
	if ins == nil {
		return ConfigPos{}
	}
	return ins.positions[posKey{arrayIdx: -1, path: joinPosPath(parts)}]
}

// HostPos returns the recorded position of the idx-th [[host]] entry itself,
// or of a nested key within that host entry when parts are given.
func (ins *TOMLInspection) HostPos(idx int, parts ...string) ConfigPos {
	return ins.arrayEntryPos("host", idx, parts...)
}

// HookPos returns the recorded position of the idx-th [[hooks]] entry itself,
// or of a nested key within that hook entry when parts are given.
func (ins *TOMLInspection) HookPos(idx int, parts ...string) ConfigPos {
	return ins.arrayEntryPos("hooks", idx, parts...)
}

func (ins *TOMLInspection) arrayEntryPos(name string, idx int, parts ...string) ConfigPos {
	if ins == nil {
		return ConfigPos{}
	}
	entries := ins.arrayPos[name]
	if len(parts) == 0 {
		if idx >= 0 && idx < len(entries) {
			return entries[idx]
		}
		return ConfigPos{}
	}
	for n := len(parts); n > 0; n-- {
		if p, ok := ins.positions[posKey{arrayName: name, arrayIdx: idx, path: joinPosPath(parts[:n])}]; ok {
			return p
		}
	}
	if idx >= 0 && idx < len(entries) {
		return entries[idx]
	}
	return ConfigPos{}
}

func joinPosPath(parts []string) string { return strings.Join(parts, "\x00") }

// stripUTF8BOM removes an optional leading UTF-8 BOM so go-toml/v2 accepts
// BOM-prefixed files while keeping line numbers intact.
func stripUTF8BOM(data []byte) []byte {
	return bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
}

// InspectTOML walks data with go-toml/v2's unstable.Parser to enforce the
// structural limits of cli-spec 13.1, record key positions for value checks,
// and detect case-folding aliases against rootType's struct fields.
func InspectTOML(path string, data []byte, rootType reflect.Type) (*TOMLInspection, error) {
	clean := stripUTF8BOM(data)
	var p unstable.Parser
	p.Reset(clean)

	w := &tomlWalker{
		path:      path,
		parser:    &p,
		rootType:  derefType(rootType),
		positions: map[posKey]ConfigPos{},
		arrayPos:  map[string][]ConfigPos{},
		arrayIdx:  map[string]int{},
		seen:      map[aliasScope]map[string]ConfigPos{},
	}
	for p.NextExpression() {
		if err := w.visitExpr(p.Expression()); err != nil {
			return nil, err
		}
	}
	ins := &TOMLInspection{
		positions: w.positions,
		arrayPos:  w.arrayPos,
		Aliases:   w.collectAliases(),
	}
	return ins, nil
}

type tomlWalker struct {
	path          string
	parser        *unstable.Parser
	rootType      reflect.Type
	positions     map[posKey]ConfigPos
	arrayPos      map[string][]ConfigPos
	arrayIdx      map[string]int
	seen          map[aliasScope]map[string]ConfigPos
	curTable      []string
	totalKeyBytes int
}

func trackedArrayName(part string) string {
	switch {
	case strings.EqualFold(part, "host"):
		return "host"
	case strings.EqualFold(part, "hooks"):
		return "hooks"
	default:
		return ""
	}
}

func (w *tomlWalker) nextArrayEntry(name string, pos ConfigPos) {
	idx := len(w.arrayPos[name])
	w.arrayPos[name] = append(w.arrayPos[name], pos)
	w.arrayIdx[name] = idx
}

func (w *tomlWalker) currentArrayIdx(name string) (int, bool) {
	idx, ok := w.arrayIdx[name]
	return idx, ok
}

func (w *tomlWalker) visitExpr(e *unstable.Node) error {
	if e == nil {
		return nil
	}
	switch e.Kind {
	case unstable.Table:
		parts, pos := w.extractKey(e.Key())
		if err := w.accountKey(parts, pos); err != nil {
			return err
		}
		w.curTable = parts
		w.recordChain(parts, pos, false)
	case unstable.ArrayTable:
		parts, pos := w.extractKey(e.Key())
		if err := w.accountKey(parts, pos); err != nil {
			return err
		}
		w.curTable = parts
		if len(parts) == 1 {
			if name := trackedArrayName(parts[0]); name != "" {
				w.nextArrayEntry(name, pos)
			}
		}
		w.recordChain(parts, pos, true)
	case unstable.KeyValue:
		parts, pos := w.extractKey(e.Key())
		full := make([]string, 0, len(w.curTable)+len(parts))
		full = append(full, w.curTable...)
		full = append(full, parts...)
		if err := w.accountKey(full, pos); err != nil {
			return err
		}
		w.recordChain(full, pos, false)
		return w.visitValue(e.Value(), full, 0)
	default:
		// Comments and other non-binding nodes need no tracking.
	}
	return nil
}

func (w *tomlWalker) visitValue(v *unstable.Node, prefix []string, depth int) error {
	if v == nil {
		return nil
	}
	switch v.Kind {
	case unstable.Array:
		depth++
		if depth > MaxConfigValueDepth {
			return w.tooLarge("value is nested more than 64 levels deep", w.nodePos(v))
		}
		var arrName string
		if len(prefix) == 1 {
			arrName = trackedArrayName(prefix[0])
		}
		it := v.Children()
		for it.Next() {
			elem := it.Node()
			if arrName != "" && elem.Kind == unstable.InlineTable {
				w.nextArrayEntry(arrName, w.nodePos(elem))
			}
			if err := w.visitValue(elem, prefix, depth); err != nil {
				return err
			}
		}
	case unstable.InlineTable:
		depth++
		if depth > MaxConfigValueDepth {
			return w.tooLarge("value is nested more than 64 levels deep", w.nodePos(v))
		}
		it := v.Children()
		for it.Next() {
			kv := it.Node()
			if kv.Kind != unstable.KeyValue {
				continue
			}
			parts, pos := w.extractKey(kv.Key())
			full := make([]string, 0, len(prefix)+len(parts))
			full = append(full, prefix...)
			full = append(full, parts...)
			if err := w.accountKey(full, pos); err != nil {
				return err
			}
			w.recordChain(full, pos, false)
			if err := w.visitValue(kv.Value(), full, depth); err != nil {
				return err
			}
		}
	default:
		// Scalar values have no nested keys or containers.
	}
	return nil
}

func (w *tomlWalker) extractKey(it unstable.Iterator) ([]string, ConfigPos) {
	var parts []string
	var pos ConfigPos
	first := true
	for it.Next() {
		n := it.Node()
		if first {
			pos = w.nodePos(n)
			first = false
		}
		parts = append(parts, string(n.Data))
	}
	return parts, pos
}

func (w *tomlWalker) nodePos(n *unstable.Node) ConfigPos {
	if n == nil || n.Raw.Length == 0 && n.Raw.Offset == 0 && len(w.parser.Data()) == 0 {
		return ConfigPos{}
	}
	sh := w.parser.Shape(n.Raw)
	return ConfigPos{Line: sh.Start.Line, Column: sh.Start.Column}
}

func (w *tomlWalker) accountKey(parts []string, pos ConfigPos) error {
	if len(parts) > MaxConfigKeyParts {
		return w.tooLarge("key has more than 64 parts", pos)
	}
	keyLen := 0
	for i, part := range parts {
		if i > 0 {
			keyLen++
		}
		keyLen += len(part)
	}
	w.totalKeyBytes += keyLen
	if w.totalKeyBytes > MaxConfigKeyBytes {
		return w.tooLarge("key names add up to more than 8 MiB", pos)
	}
	return nil
}

func (w *tomlWalker) tooLarge(msg string, pos ConfigPos) error {
	return &ConfigReadError{
		Path:   w.path,
		Code:   "too_large",
		Msg:    msg,
		Line:   pos.Line,
		Column: pos.Column,
	}
}

func (w *tomlWalker) recordAlias(scopeArray string, scopeIdx int, canon []string, tag, part string, pos ConfigPos) {
	sc := aliasScope{arrayName: scopeArray, arrayIdx: scopeIdx, table: strings.Join(canon, "."), canon: tag}
	if w.seen[sc] == nil {
		w.seen[sc] = map[string]ConfigPos{}
	}
	if _, exists := w.seen[sc][part]; !exists {
		w.seen[sc][part] = pos
	}
}

// recordChain walks rootType along parts, recording canonical positions and
// detecting case-folding aliases on known struct fields without folding free
// maps.
func (w *tomlWalker) recordChain(parts []string, pos ConfigPos, isArrayTable bool) {
	t := w.rootType
	canon := make([]string, 0, len(parts))
	scopeArray, scopeIdx := "", -1
	for i, part := range parts {
		t = derefType(t)
		if t == nil {
			canon = append(canon, part)
			continue
		}
		if t.Kind() == reflect.Slice {
			t = derefType(t.Elem())
		}
		if t.Kind() == reflect.Map {
			// Free maps keep exact keys; descend when the map value is a struct
			// (such as [profiles.<name>] and [repos."<origin>"]) so nested fields
			// keep exact line/column positions.
			if elem := derefType(t.Elem()); elem != nil && elem.Kind() == reflect.Struct {
				canon = append(canon, part)
				t = elem
				continue
			}
			canon = append(canon, parts[i:]...)
			break
		}
		if t.Kind() != reflect.Struct {
			canon = append(canon, part)
			t = nil
			continue
		}
		tag, ft, ok := matchStructField(t, part)
		if !ok {
			canon = append(canon, part)
			t = nil
			continue
		}
		w.recordAlias(scopeArray, scopeIdx, canon, tag, part, pos)
		canon = append(canon, tag)
		if i == 0 {
			if idx, ok := w.currentArrayIdx(tag); ok {
				scopeArray, scopeIdx = tag, idx
			}
		}
		t = ft
		if isArrayTable && i == len(parts)-1 {
			break
		}
	}
	if len(canon) == 0 {
		return
	}
	keyParts := canon
	arrName, arrIdx := "", -1
	if idx, ok := w.currentArrayIdx(canon[0]); ok {
		arrName, arrIdx = canon[0], idx
		keyParts = canon[1:]
	}
	if len(keyParts) > 0 {
		k := posKey{arrayName: arrName, arrayIdx: arrIdx, path: joinPosPath(keyParts)}
		if _, exists := w.positions[k]; !exists {
			w.positions[k] = pos
		}
	}
}

func (w *tomlWalker) collectAliases() []FieldAlias {
	var out []FieldAlias
	for sc, spellings := range w.seen {
		if len(spellings) < 2 {
			continue
		}
		names := make([]string, 0, len(spellings))
		for s := range spellings {
			names = append(names, s)
		}
		sort.Strings(names)
		// Spec 13.2: report both spellings and the line of the second key in
		// sorted order.
		out = append(out, FieldAlias{
			Table:     sc.table,
			Canonical: sc.canon,
			First:     names[0],
			Second:    names[1],
			Pos:       spellings[names[1]],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Pos.Line != out[j].Pos.Line {
			return out[i].Pos.Line < out[j].Pos.Line
		}
		if out[i].Table != out[j].Table {
			return out[i].Table < out[j].Table
		}
		return out[i].First < out[j].First
	})
	return out
}

// DecodeConfigStrict decodes TOML bytes into dst using go-toml/v2's
// DisallowUnknownFields, after running structural bounds and alias inspection.
// If only unknown keys were encountered, strictErr is non-nil, dst holds all
// decoded known fields, and err is nil.
func DecodeConfigStrict(path string, data []byte, dst any) (strictErr *tomlv2.StrictMissingError, ins *TOMLInspection, err error) {
	ins, err = InspectTOML(path, data, reflect.TypeOf(dst))
	if err != nil {
		return nil, nil, err
	}
	clean := stripUTF8BOM(data)
	dec := tomlv2.NewDecoder(bytes.NewReader(clean)).DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var sme *tomlv2.StrictMissingError
		if errors.As(err, &sme) {
			return sme, ins, nil
		}
		return nil, ins, fmt.Errorf("decode %s: %w", path, err)
	}
	return nil, ins, nil
}

// DecodeConfigLoose decodes TOML bytes into dst using go-toml/v2 without
// failing on unknown keys, while enforcing structural limits and reporting any
// case-folding duplicate keys in the returned TOMLInspection.Aliases for
// callers to reject.
func DecodeConfigLoose(path string, data []byte, dst any) (*TOMLInspection, error) {
	ins, err := InspectTOML(path, data, reflect.TypeOf(dst))
	if err != nil {
		return nil, err
	}
	clean := stripUTF8BOM(data)
	if err := tomlv2.NewDecoder(bytes.NewReader(clean)).Decode(dst); err != nil {
		return ins, fmt.Errorf("decode %s: %w", path, err)
	}
	return ins, nil
}

// tomlError turns a go-toml/v2 decode error into a KindUsage UserError with
// file, line, column and a Try: hint pointing to config check.
func tomlError(path string, err error) error {
	msg, line, col := err.Error(), 0, 0
	var de *tomlv2.DecodeError
	if errors.As(err, &de) {
		line, col = de.Position()
		msg = strings.TrimPrefix(de.Error(), "toml: ")
	}
	where := path
	if line > 0 {
		where = fmt.Sprintf("%s, line %d, column %d", path, line, col)
	}
	return &UserError{
		Msg:  where + ": " + strings.TrimPrefix(msg, "toml: "),
		Hint: configCheckHint(),
		Code: "bad_config",
		Kind: KindUsage,
	}
}

func aliasError(path string, a FieldAlias) error {
	where := path
	if a.Pos.Line > 0 {
		where = fmt.Sprintf("%s, line %d, column %d", path, a.Pos.Line, a.Pos.Column)
	}
	scope := "top level"
	if a.Table != "" {
		scope = "[" + a.Table + "]"
	}
	return &UserError{
		Msg:  fmt.Sprintf("%s: %q and %q both name %q in %s", where, a.First, a.Second, a.Canonical, scope),
		Hint: configCheckHint(),
		Code: "bad_config",
		Kind: KindUsage,
	}
}
