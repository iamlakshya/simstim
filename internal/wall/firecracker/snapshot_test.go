package firecracker

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func TestBuildRestoreArgvAndJailSpec(t *testing.T) {
	cfg := VMConfig{
		VMMPath:         "/opt/fc/firecracker",
		ConfigPath:      "/tmp/sess/fc.json",
		APISocket:       "/tmp/sess/vmm.sock",
		VsockSocket:     "/tmp/sess/v.sock",
		KernelPath:      "/opt/fc/vmlinux",
		CPUs:            2,
		MemoryBytes:     1 << 30,
		Tools:           microvm.DiskVerity{Path: "/opt/fc/tools.erofs", RootHash: strings.Repeat("a", 64), DataBlocks: 64},
		SessionDiskPath: "/tmp/sess/disk.img",
		RestoreDir:      "/tmp/sess/memory",
	}

	argv, err := BuildRestoreArgv(cfg)
	if err != nil {
		t.Fatalf("BuildRestoreArgv(MMIO): %v", err)
	}
	want := []string{"--api-sock", cfg.APISocket}
	if !slices.Equal(argv, want) {
		t.Fatalf("BuildRestoreArgv(MMIO) = %v, want %v", argv, want)
	}

	pciCfg := cfg
	pciCfg.Transport = TransportPCI
	pciArgv, err := BuildRestoreArgv(pciCfg)
	if err != nil {
		t.Fatalf("BuildRestoreArgv(PCI): %v", err)
	}
	if !slices.Contains(pciArgv, "--enable-pci") {
		t.Fatalf("BuildRestoreArgv(PCI) missing --enable-pci: %v", pciArgv)
	}

	bad := cfg
	bad.RestoreDir = ""
	if _, err := BuildRestoreArgv(bad); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Errorf("empty RestoreDir err = %v, want Try hint", err)
	}

	spec := VMMJailSpec(cfg, cfg.VMMPath, argv)
	foundRestore := false
	for _, b := range spec.Binds {
		if b.Src == cfg.RestoreDir && b.Mode == jail.BindRW {
			foundRestore = true
		}
		if b.Src == cfg.ConfigPath {
			t.Errorf("restore VMMJailSpec should not bind absent ConfigPath %q", cfg.ConfigPath)
		}
	}
	if !foundRestore {
		t.Fatalf("restore VMMJailSpec missing writable RestoreDir %q: %+v", cfg.RestoreDir, spec.Binds)
	}
}

func TestClientSnapshotAPIsAndRollback(t *testing.T) {
	dir := testhome.TempDir(t, "fcsnap")
	apiSock := filepath.Join(dir, "fc.sock")

	var (
		mu         sync.Mutex
		calls      []string
		failCreate bool
	)
	ln, err := net.Listen("unix", apiSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/vm", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		calls = append(calls, r.Method+" /vm "+body["state"])
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/snapshot/create", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		calls = append(calls, r.Method+" /snapshot/create "+body["snapshot_type"])
		fail := failCreate
		mu.Unlock()
		if fail {
			http.Error(w, "out of space", http.StatusInternalServerError)
			return
		}
		_ = os.WriteFile(body["snapshot_path"], []byte("vmstate"), 0o644)
		_ = os.WriteFile(body["mem_file_path"], []byte("memdata"), 0o644)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/snapshot/load", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			SnapshotPath string `json:"snapshot_path"`
			MemBackend   struct {
				BackendType string `json:"backend_type"`
				BackendPath string `json:"backend_path"`
			} `json:"mem_backend"`
			ResumeVM bool `json:"resume_vm"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		calls = append(calls, r.Method+" /snapshot/load "+body.MemBackend.BackendType)
		mu.Unlock()
		if !body.ResumeVM || body.MemBackend.BackendType != "File" {
			http.Error(w, "bad load payload", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	sb := NewSandbox(SandboxOptions{
		Config: VMConfig{APISocket: apiSock},
	})
	dest := filepath.Join(dir, "memory")
	if err := sb.PauseAndSnapshot(context.Background(), dest); err != nil {
		t.Fatalf("PauseAndSnapshot: %v", err)
	}
	for _, name := range []string{SnapshotStateFile, SnapshotMemoryFile} {
		fi, err := os.Stat(filepath.Join(dest, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 0600", name, fi.Mode().Perm())
		}
	}

	cl := NewClient(apiSock, TransportMMIO)
	if err := cl.LoadSnapshot(context.Background(), filepath.Join(dest, SnapshotStateFile), filepath.Join(dest, SnapshotMemoryFile), true); err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}

	// Failure on /snapshot/create must trigger PATCH /vm Resumed rollback.
	mu.Lock()
	failCreate = true
	calls = nil
	mu.Unlock()
	if err := sb.PauseAndSnapshot(context.Background(), filepath.Join(dir, "memory-fail")); err == nil {
		t.Fatal("expected PauseAndSnapshot error when /snapshot/create fails")
	}
	mu.Lock()
	gotCalls := append([]string(nil), calls...)
	mu.Unlock()
	wantRollback := []string{"PATCH /vm Paused", "PUT /snapshot/create Full", "PATCH /vm Resumed"}
	if !slices.Equal(gotCalls, wantRollback) {
		t.Fatalf("rollback calls = %v, want %v", gotCalls, wantRollback)
	}
}

func TestSandboxStartRestoreLoadsSnapshotWithoutConfigFile(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("fake POSIX shell VMM test runs on Linux")
	}
	tmp := testhome.TempDir(t, "fcrest")
	argsFile := filepath.Join(tmp, "vmm.args")
	vsockPath := filepath.Join(tmp, "v.sock")
	apiSockPath := filepath.Join(tmp, "fc.sock")
	cfgPath := filepath.Join(tmp, "fc.json")
	restoreDir := filepath.Join(tmp, "memory")
	if err := os.MkdirAll(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, SnapshotStateFile), []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, SnapshotMemoryFile), []byte("mem"), 0o600); err != nil {
		t.Fatal(err)
	}

	vmmScript := filepath.Join(tmp, "fake-fc.sh")
	scriptBody := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\n" +
		"trap 'exit 0' TERM INT\n" +
		"while true; do sleep 1; done\n"
	if err := os.WriteFile(vmmScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}

	loadedCh := make(chan struct{}, 1)
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(argsFile); err == nil {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		apiLn, err := net.Listen("unix", apiSockPath)
		if err != nil {
			return
		}
		defer apiLn.Close()
		var vln net.Listener
		mux := http.NewServeMux()
		mux.HandleFunc("/snapshot/load", func(w http.ResponseWriter, _ *http.Request) {
			var verr error
			vln, verr = net.Listen("unix", vsockPath)
			if verr == nil {
				go func(l net.Listener) {
					defer l.Close()
					c, err := l.Accept()
					if err != nil {
						return
					}
					defer c.Close()
					br := bufio.NewReader(c)
					line, err := br.ReadString('\n')
					if err == nil && strings.TrimSpace(line) == "CONNECT 1024" {
						_, _ = io.WriteString(c, "OK 42001\n")
						_, _ = io.Copy(io.Discard, br)
					}
				}(vln)
			}
			select {
			case loadedCh <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusNoContent)
		})
		srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = srv.Serve(apiLn) }()
		<-loadedCh
		time.Sleep(2 * time.Second)
		_ = srv.Close()
	}()

	sb := NewSandbox(SandboxOptions{
		Config: VMConfig{
			VMMPath:     vmmScript,
			ConfigPath:  cfgPath,
			APISocket:   apiSockPath,
			VsockSocket: vsockPath,
			RestoreDir:  restoreDir,
		},
		DisableJail:   true,
		BootTimeout:   5 * time.Second,
		VsockInterval: 20 * time.Millisecond,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := sb.Start(ctx)
	if err != nil {
		t.Fatalf("Sandbox.Start(restore): %v", err)
	}
	_ = conn.Close()
	defer func() {
		_ = sb.ShutdownVMM(context.Background())
		_ = sb.Destroy()
	}()

	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Errorf("restore unexpectedly wrote fc.json at %s", cfgPath)
	}
	rawArgs, _ := os.ReadFile(argsFile)
	if strings.Contains(string(rawArgs), "--config-file") || !strings.Contains(string(rawArgs), "--api-sock") {
		t.Fatalf("unexpected restore argv: %q", string(rawArgs))
	}
}

func TestSandboxStartRestoreReportsSilentSignalExit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("fake POSIX shell VMM test runs on Linux")
	}
	tmp := testhome.TempDir(t, "fckill")
	restoreDir := filepath.Join(tmp, "memory")
	if err := os.MkdirAll(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	vmmScript := filepath.Join(tmp, "fake-fc-kill.sh")
	if err := os.WriteFile(vmmScript, []byte("#!/bin/sh\nkill -9 $$\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	sb := NewSandbox(SandboxOptions{
		Config: VMConfig{
			VMMPath:     vmmScript,
			APISocket:   filepath.Join(tmp, "fc.sock"),
			VsockSocket: filepath.Join(tmp, "v.sock"),
			RestoreDir:  restoreDir,
		},
		DisableJail:   true,
		BootTimeout:   5 * time.Second,
		VsockInterval: 20 * time.Millisecond,
	})
	_, err := sb.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "signal killed") {
		t.Fatalf("Start err = %v, want signal killed detail", err)
	}
}

func TestPauseAndSnapshotResumesOnChmodFailure(t *testing.T) {
	dir := testhome.TempDir(t, "fcchmod")
	apiSock := filepath.Join(dir, "fc.sock")

	var (
		mu    sync.Mutex
		calls []string
	)
	ln, err := net.Listen("unix", apiSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/vm", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		calls = append(calls, r.Method+" /vm "+body["state"])
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/snapshot/create", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		calls = append(calls, r.Method+" /snapshot/create")
		mu.Unlock()
		// Create vmstate but omit mem so os.Chmod(mem) fails.
		_ = os.WriteFile(body["snapshot_path"], []byte("vmstate"), 0o644)
		w.WriteHeader(http.StatusNoContent)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	sb := NewSandbox(SandboxOptions{
		Config: VMConfig{APISocket: apiSock},
	})
	if err := sb.PauseAndSnapshot(context.Background(), filepath.Join(dir, "memory")); err == nil {
		t.Fatal("PauseAndSnapshot succeeded with missing mem file, want chmod error")
	}
	mu.Lock()
	gotCalls := append([]string(nil), calls...)
	mu.Unlock()
	want := []string{"PATCH /vm Paused", "PUT /snapshot/create", "PATCH /vm Resumed"}
	if !slices.Equal(gotCalls, want) {
		t.Fatalf("calls = %v, want %v (VM must resume on chmod error)", gotCalls, want)
	}
}

func TestLoadSnapshotWaitsForListeningSocket(t *testing.T) {
	dir := testhome.TempDir(t, "fcbind")
	apiSock := filepath.Join(dir, "fc.sock")
	restoreDir := filepath.Join(dir, "memory")
	if err := os.MkdirAll(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, SnapshotStateFile), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, SnapshotMemoryFile), []byte("m"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Place a non-listening socket path on disk first so os.Stat succeeds
	// immediately while connect() fails with ECONNREFUSED, simulating the
	// bind()-before-listen() window.
	if err := os.WriteFile(apiSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	srvReady := make(chan struct{})
	var srv *http.Server
	var ln net.Listener
	go func() {
		time.Sleep(80 * time.Millisecond)
		_ = os.Remove(apiSock)
		var lerr error
		ln, lerr = net.Listen("unix", apiSock)
		if lerr != nil {
			return
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/snapshot/load", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		close(srvReady)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		select {
		case <-srvReady:
			_ = srv.Close()
			_ = ln.Close()
		default:
		}
	})

	sb := NewSandbox(SandboxOptions{
		Config: VMConfig{APISocket: apiSock, RestoreDir: restoreDir},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sb.loadSnapshot(ctx, sb.opts.Config); err != nil {
		t.Fatalf("loadSnapshot failed across bind-before-listen window: %v", err)
	}
}

func TestPauseAndSnapshotJoinsResumeRollbackError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test requires unix")
	}
	dir := testhome.TempDir(t, "fcresumeerr")
	apiSock := filepath.Join(dir, "fc.sock")

	ln, err := net.Listen("unix", apiSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/vm", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["state"] == "Resumed" {
			http.Error(w, "resume exploded", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/snapshot/create", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "disk full during snapshot", http.StatusInternalServerError)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	sb := NewSandbox(SandboxOptions{
		Config: VMConfig{APISocket: apiSock, Transport: TransportMMIO},
	})
	err = sb.PauseAndSnapshot(context.Background(), filepath.Join(dir, "memory"))
	if err == nil {
		t.Fatal("PauseAndSnapshot succeeded, want joined snapshot and resume errors")
	}
	if !strings.Contains(err.Error(), "disk full during snapshot") || !strings.Contains(err.Error(), "resume VM after snapshot failure") || !strings.Contains(err.Error(), "resume exploded") {
		t.Fatalf("PauseAndSnapshot err = %v, want both snapshot and rollback resume errors", err)
	}
}
