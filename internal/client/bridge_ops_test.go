package client

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func loadClientAPIBridgeOpConsts(t *testing.T) map[string]string {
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
	return consts
}

func TestClientBridgeCallsUseAPIConstants(t *testing.T) {
	opConsts := loadClientAPIBridgeOpConsts(t)

	// Map bridge-invoking function/method names to the index of their op argument.
	opArgIndex := map[string]int{
		"Call":             1,
		"callAlerts":       1,
		"callDebug":        1,
		"callBundle":       1,
		"openBridgeStream": 3,
		"OpenStreamOp":     3,
	}

	dirs := []string{".", filepath.Join("..", "cli")}
	fset := token.NewFileSet()
	seenCalls := 0

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(dir, name)
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				fnName := calledName(call.Fun)
				idx, tracked := opArgIndex[fnName]
				if !tracked || idx >= len(call.Args) {
					return true
				}
				arg := call.Args[idx]
				pos := fset.Position(arg.Pos())
				switch e := arg.(type) {
				case *ast.BasicLit:
					if e.Kind == token.STRING {
						t.Errorf("%s:%d: %s uses bare bridge op literal %s; use api.Op*", path, pos.Line, fnName, e.Value)
					}
				case *ast.SelectorExpr:
					pkgIdent, ok := e.X.(*ast.Ident)
					if !ok || pkgIdent.Name != "api" {
						return true
					}
					val, ok := opConsts[e.Sel.Name]
					if !ok {
						t.Errorf("%s:%d: %s passes api.%s, which is not a bridge Op* constant in internal/api/bridge_ops.go", path, pos.Line, fnName, e.Sel.Name)
						return true
					}
					if _, registered := api.LookupBridgeOp(val); !registered {
						t.Errorf("%s:%d: %s passes api.%s (%q), which is missing from api.BridgeOps()", path, pos.Line, fnName, e.Sel.Name, val)
						return true
					}
					seenCalls++
				}
				return true
			})
		}
	}

	if seenCalls == 0 {
		t.Fatal("expected to verify api.Op* bridge calls in internal/client and internal/cli, found 0")
	}
}

func calledName(fun ast.Expr) string {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	default:
		return ""
	}
}
