package host

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func loadAPIBridgeOpConsts(t *testing.T) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	path := filepath.Join("..", "api", "bridge_ops.go")
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	consts := map[string]string{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if !strings.HasPrefix(name.Name, "Op") || i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				val, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatalf("unquote %s: %v", name.Name, err)
				}
				consts[name.Name] = val
			}
		}
	}
	if len(consts) == 0 {
		t.Fatalf("found no Op* constants in %s", path)
	}
	return consts
}

func TestBridgeOpsMatchHostHandlers(t *testing.T) {
	opConsts := loadAPIBridgeOpConsts(t)

	// Top-level non-streaming dispatchers cover every non-streaming bridge op;
	// secondary dispatchers (alertsRequest, handlePolicy, serveStream) must
	// also use api.Op* constants rather than bare string literals.
	topLevel := map[string]map[string]bool{
		"bridge.go":         {"handle": true},
		"bridge_ops.go":     {"handleMore": true},
		"bridge_sandbox.go": {"handleSandbox": true},
		"bridge_debug.go":   {"handleDebug": true},
		"bridge_images.go":  {"handleImages": true},
	}
	secondary := map[string]map[string]bool{
		"alerts_ops.go":    {"alertsRequest": true},
		"bridge_policy.go": {"handlePolicy": true},
		"bridge_stream.go": {"serveStream": true},
	}

	handledNonStreaming := map[string]string{}
	fset := token.NewFileSet()

	inspectFile := func(file string, fnNames map[string]bool, recordTop bool) {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || !fnNames[fd.Name.Name] {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				sw, ok := n.(*ast.SwitchStmt)
				if !ok || !isOpSwitchTag(sw.Tag) {
					return true
				}
				for _, stmt := range sw.Body.List {
					cc, ok := stmt.(*ast.CaseClause)
					if !ok {
						continue
					}
					for _, expr := range cc.List {
						pos := fset.Position(expr.Pos())
						switch e := expr.(type) {
						case *ast.BasicLit:
							if e.Kind == token.STRING {
								t.Errorf("%s:%d: bare bridge op literal %s in %s; use api.Op*", file, pos.Line, e.Value, fd.Name.Name)
							}
						case *ast.SelectorExpr:
							pkgIdent, ok := e.X.(*ast.Ident)
							if !ok || pkgIdent.Name != "api" {
								t.Errorf("%s:%d: unexpected selector %v in %s; use api.Op*", file, pos.Line, e, fd.Name.Name)
								continue
							}
							val, ok := opConsts[e.Sel.Name]
							if !ok {
								t.Errorf("%s:%d: api.%s is not a bridge Op* constant in internal/api/bridge_ops.go", file, pos.Line, e.Sel.Name)
								continue
							}
							if recordTop {
								if prev, dup := handledNonStreaming[val]; dup {
									t.Errorf("%s:%d: duplicate bridge handler for %q (already handled in %s)", file, pos.Line, val, prev)
								}
								handledNonStreaming[val] = file
							}
						}
					}
				}
				return true
			})
		}
	}

	for file, fns := range topLevel {
		inspectFile(file, fns, true)
	}
	for file, fns := range secondary {
		inspectFile(file, fns, false)
	}

	registered := map[string]api.BridgeOpSpec{}
	for _, spec := range api.BridgeOps() {
		registered[spec.Op] = spec
		if isStreamingOp(spec.Op) != spec.Streaming {
			t.Errorf("isStreamingOp(%q) = %v, want %v", spec.Op, isStreamingOp(spec.Op), spec.Streaming)
		}
		if spec.Streaming {
			if file, ok := handledNonStreaming[spec.Op]; ok {
				t.Errorf("streaming op %q is also handled as non-streaming in %s", spec.Op, file)
			}
			continue
		}
		if _, ok := handledNonStreaming[spec.Op]; !ok {
			t.Errorf("bridge op %q is in api.BridgeOps() as non-streaming, but no host bridge handler dispatches it", spec.Op)
		}
	}

	for op, file := range handledNonStreaming {
		if _, ok := registered[op]; !ok {
			t.Errorf("host bridge handler in %s serves %q, which is missing from api.BridgeOps()", file, op)
		}
	}
}

func isOpSwitchTag(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name == "op"
	case *ast.SelectorExpr:
		return e.Sel.Name == "Op"
	default:
		return false
	}
}

func TestBridgeOpsFeaturesAdvertised(t *testing.T) {
	features := BridgeFeatures()
	for _, spec := range api.BridgeOps() {
		if spec.Feature == "" {
			continue
		}
		if !slices.Contains(features, spec.Feature) {
			t.Errorf("api.BridgeOps() op %q advertises feature %q, which is missing from host.BridgeFeatures()", spec.Op, spec.Feature)
		}
	}
}

func TestSessionOpsMatchBridgeTable(t *testing.T) {
	seen := map[string]bool{"kill": true}
	if !sessionOps["kill"] {
		t.Error("sessionOps must include defensive \"kill\" guard")
	}
	for _, spec := range api.BridgeOps() {
		if spec.SessionOp {
			seen[spec.Op] = true
		}
		if sessionOps[spec.Op] != spec.SessionOp {
			t.Errorf("sessionOps[%q] = %v, want %v (from api.BridgeOps)", spec.Op, sessionOps[spec.Op], spec.SessionOp)
		}
	}
	for op, guarded := range sessionOps {
		if guarded && !seen[op] {
			t.Errorf("sessionOps[%q] = true, but %q is not marked SessionOp in api.BridgeOps()", op, op)
		}
	}
}
