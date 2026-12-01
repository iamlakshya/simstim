package supervisor

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// abundantTestDiskUsage returns a healthy 50% free reading (50 GiB of 100 GiB)
// so internal supervisor tests never trip the real 5% disk_full guard on a
// nearly full developer disk.
func abundantTestDiskUsage(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true }

// testSupervisorOptions ensures Options.DiskUsageFunc is populated for hermetic
// tests unless the caller explicitly supplied a custom DiskUsageFunc.
func testSupervisorOptions(opt Options) Options {
	if opt.DiskUsageFunc == nil {
		opt.DiskUsageFunc = abundantTestDiskUsage
	}
	return opt
}

// runTestSupervisor invokes RunWith with hermetic disk-usage defaults so tests
// never read the real host filesystem unless they supply Options.DiskUsageFunc.
func runTestSupervisor(id string, sb Sandbox, opt Options) error {
	return RunWith(id, sb, testSupervisorOptions(opt))
}

func TestDefaultDiskUsageGuardPanicsWithoutOverride(t *testing.T) {
	if DefaultDiskUsageFunc == nil {
		t.Fatal("TestMain did not install DefaultDiskUsageFunc guard")
	}
	var panicked any
	func() {
		defer func() { panicked = recover() }()
		_, _, _ = (&Supervisor{}).diskUsage(t.TempDir())
	}()
	msg, ok := panicked.(string)
	if !ok || !strings.Contains(msg, "real host disk") {
		t.Fatalf("Supervisor.diskUsage panic = %#v, want panic naming real host disk", panicked)
	}

	got := testSupervisorOptions(Options{})
	if got.DiskUsageFunc == nil {
		t.Fatal("testSupervisorOptions left DiskUsageFunc nil")
	}
	s := &Supervisor{opt: got}
	avail, total, valid := s.diskUsage(t.TempDir())
	if !valid || total <= 0 || avail*100 < total*5 {
		t.Fatalf("Supervisor.diskUsage with testSupervisorOptions = (%d, %d, %v), want >= 5%% free", avail, total, valid)
	}

	custom := func(string) (int64, int64, bool) { return 1 << 30, 100 << 30, true }
	preserved := testSupervisorOptions(Options{DiskUsageFunc: custom})
	if a, tot, _ := (&Supervisor{opt: preserved}).diskUsage(t.TempDir()); a != 1<<30 || tot != 100<<30 {
		t.Fatalf("testSupervisorOptions overwrote caller DiskUsageFunc: got (%d, %d)", a, tot)
	}
}

// TestAllSupervisorTestsAvoidRealDiskUsage parses every *_test.go file in this
// package (regardless of build tags) and fails if any test calls Run or RunWith
// directly without supplying Options.DiskUsageFunc or using one of the blessed
// hermetic helpers (runSupervisorBG, runTestSupervisor).
func TestAllSupervisorTestsAvoidRealDiskUsage(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatalf("glob test files: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no *_test.go files found in package directory")
	}
	fset := token.NewFileSet()
	for _, path := range files {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if isBlessedRunWithWrapper(path, fn.Name.Name) {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if isRunCall(call.Fun) {
					pos := fset.Position(call.Pos())
					t.Errorf("%s:%d: direct Run call uses default Options without DiskUsageFunc; use runSupervisorBG or runTestSupervisor",
						pos.Filename, pos.Line)
					return true
				}
				if !isRunWithCall(call.Fun) {
					return true
				}
				if len(call.Args) < 3 || !optionsExprSetsDiskUsage(call.Args[2]) {
					pos := fset.Position(call.Pos())
					t.Errorf("%s:%d: direct RunWith call without Options.DiskUsageFunc; use runSupervisorBG, runTestSupervisor, or set DiskUsageFunc explicitly",
						pos.Filename, pos.Line)
				}
				return true
			})
		}
	}
}

func isBlessedRunWithWrapper(file, fnName string) bool {
	base := filepath.Base(file)
	return (base == "harness_test.go" && (fnName == "runSupervisorBG" || fnName == "runTestSupervisor")) ||
		(base == "disk_hermetic_test.go" && fnName == "runTestSupervisor")
}

func isRunCall(fun ast.Expr) bool {
	switch e := fun.(type) {
	case *ast.Ident:
		return e.Name == "Run"
	case *ast.SelectorExpr:
		pkg, ok := e.X.(*ast.Ident)
		return ok && pkg.Name == "supervisor" && e.Sel.Name == "Run"
	default:
		return false
	}
}

func isRunWithCall(fun ast.Expr) bool {
	switch e := fun.(type) {
	case *ast.Ident:
		return e.Name == "RunWith"
	case *ast.SelectorExpr:
		return e.Sel.Name == "RunWith"
	default:
		return false
	}
}

func optionsExprSetsDiskUsage(expr ast.Expr) bool {
	if call, ok := expr.(*ast.CallExpr); ok {
		if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "testSupervisorOptions" {
			return true
		}
	}
	lit, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		id, ok := kv.Key.(*ast.Ident)
		if !ok || id.Name != "DiskUsageFunc" {
			continue
		}
		if val, ok := kv.Value.(*ast.Ident); ok && val.Name == "nil" {
			return false
		}
		return true
	}
	return false
}
