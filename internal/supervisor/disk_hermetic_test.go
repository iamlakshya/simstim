package supervisor

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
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

func TestDirSizeBoundedEarlyExitBudgetCancelAndErrors(t *testing.T) {
	root := t.TempDir()
	for i := range 6 {
		name := filepath.Join(root, "f"+string(rune('a'+i))+".bin")
		if err := os.WriteFile(name, make([]byte, 512), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Early exit once limit is exceeded.
	used, budgetHit, err := dirSizeBounded(root, 700, nil, 1000, time.Second)
	if err != nil || budgetHit || used <= 700 || used >= 6*512 {
		t.Fatalf("dirSizeBounded(limit=700) = (%d, %v, %v), want >700 and <3072 with no error/budgetHit", used, budgetHit, err)
	}

	// 2. Entry budget stops walk and reports budgetHit (with unbounded duration).
	_, budgetHit, err = dirSizeBounded(root, 1<<20, nil, 2, 0)
	if err != nil || !budgetHit {
		t.Fatalf("dirSizeBounded(maxEntries=2) = (budgetHit=%v, err=%v), want (true, nil)", budgetHit, err)
	}

	// 3. Closed done channel cancels walk promptly.
	done := make(chan struct{})
	close(done)
	if _, _, err := dirSizeBounded(root, 1<<20, done, 1000, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("dirSizeBounded(closed done) err = %v, want context.Canceled", err)
	}

	// 4. Unreadable subdirectory returns error instead of silently returning 0,
	// while still counting readable peer files.
	if os.Geteuid() != 0 {
		locked := filepath.Join(root, "locked")
		if err := os.Mkdir(locked, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(locked, "hidden.bin"), make([]byte, 4096), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })

		used, _, err := dirSizeBounded(root, 1<<20, nil, 1000, time.Second)
		if err == nil {
			t.Fatalf("dirSizeBounded with chmod 000 subdir returned nil error (used=%d), want permission error", used)
		}
		if used != 6*512 {
			t.Fatalf("dirSizeBounded readable peer total = %d, want %d", used, 6*512)
		}
	}
}

func TestCheckDiskResumesAcrossBudgetAndEnforcesTotalCap(t *testing.T) {
	origMax := diskWalkMaxEntriesForTest
	origTotal := diskWalkMaxTotalEntriesForTest
	origDur := diskWalkMaxDurationForTest
	diskWalkMaxEntriesForTest = 2
	diskWalkMaxTotalEntriesForTest = 20
	diskWalkMaxDurationForTest = time.Second
	t.Cleanup(func() {
		diskWalkMaxEntriesForTest = origMax
		diskWalkMaxTotalEntriesForTest = origTotal
		diskWalkMaxDurationForTest = origDur
	})

	newTestDiskSup := func(t *testing.T, id string, diskMax int64) (*Supervisor, string) {
		t.Helper()
		home := testhome.TempDir(t, "dskres-")
		t.Setenv("HOME", home)
		t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
		t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))
		sessDir := paths.SessionDir(id)
		if err := os.MkdirAll(sessDir, 0o700); err != nil {
			t.Fatal(err)
		}
		aud, err := openAuditLog(paths.AuditLog(id))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = aud.Close() })
		m := &host.Manifest{
			Schema: 1,
			ID:     id,
			Name:   "disk-resume",
			Limits: host.Limits{DiskMax: diskMax},
			Wall:   &host.WallRecord{Level: "process", Driver: "process"},
		}
		sup := &Supervisor{
			id:     id,
			opt:    Options{DiskCheckInterval: time.Nanosecond, DiskUsageFunc: abundantTestDiskUsage},
			log:    slog.New(slog.DiscardHandler),
			audit:  aud,
			m:      m,
			stopCh: make(chan stopRequest, 1),
			doneCh: make(chan struct{}),
		}
		t.Cleanup(sup.closeDiskWalk)
		return sup, sessDir
	}

	// 1. Flat directory with more entries than diskWalkMaxEntriesForTest plus a
	// nested large file hidden beyond the first slice: resuming across ticks must
	// eventually reach the large file and trigger disk_full instead of restarting.
	sup1, sessDir1 := newTestDiskSup(t, "dskr1234", 1024)
	for i := range 6 {
		p := filepath.Join(sessDir1, fmt.Sprintf("tiny-%02d.txt", i))
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	nested := filepath.Join(sessDir1, "sub")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "big.bin"), make([]byte, 2048), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	triggered := false
	for i := range 10 {
		sup1.checkDisk(now.Add(time.Duration(i) * time.Millisecond))
		select {
		case req := <-sup1.stopCh:
			if req.kind != stopKindDiskFull || !strings.Contains(req.reason, "above disk_max") {
				t.Fatalf("unexpected stopReq: %+v", req)
			}
			triggered = true
		default:
		}
		if triggered {
			break
		}
	}
	if !triggered {
		t.Fatal("checkDisk did not detect large file hidden beyond per-check traversal budget")
	}
	if sup1.diskWalk != nil {
		t.Fatal("diskWalk was not closed and cleared after triggering disk_full")
	}

	// 2. Tree exceeding diskWalkMaxTotalEntriesForTest (all small files under
	// disk_max) triggers a conservative disk_full stop instead of bypassing disk_max.
	diskWalkMaxEntriesForTest = 2
	diskWalkMaxTotalEntriesForTest = 5
	sup2, sessDir2 := newTestDiskSup(t, "dskr2345", 1<<20)
	for i := range 8 {
		p := filepath.Join(sessDir2, fmt.Sprintf("f-%02d.txt", i))
		if err := os.WriteFile(p, []byte("a"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	triggeredCap := false
	for i := range 6 {
		sup2.checkDisk(now.Add(time.Duration(i) * time.Millisecond))
		select {
		case req := <-sup2.stopCh:
			if req.kind != stopKindDiskFull || !strings.Contains(req.reason, "measurement limit") {
				t.Fatalf("unexpected cap stopReq: %+v", req)
			}
			triggeredCap = true
		default:
		}
		if triggeredCap {
			break
		}
	}
	if !triggeredCap {
		t.Fatal("checkDisk did not trigger conservative disk_full when total entry cap was exceeded")
	}
	if sup2.diskWalk != nil {
		t.Fatal("diskWalk was not closed and cleared after hitting total entry cap")
	}

	// 3. Tree under both disk_max and total entry cap finishes across slices and
	// clears s.diskWalk cleanly without triggering disk_full.
	diskWalkMaxEntriesForTest = 2
	diskWalkMaxTotalEntriesForTest = 20
	sup3, sessDir3 := newTestDiskSup(t, "dskr3456", 1<<20)
	for i := range 5 {
		p := filepath.Join(sessDir3, fmt.Sprintf("ok-%02d.txt", i))
		if err := os.WriteFile(p, []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 6 {
		sup3.checkDisk(now.Add(time.Duration(i) * time.Millisecond))
	}
	select {
	case req := <-sup3.stopCh:
		t.Fatalf("unexpected stopReq on healthy tree: %+v", req)
	default:
	}
	if sup3.diskWalk != nil {
		t.Fatal("diskWalk was not cleared after completing sweep")
	}
}
