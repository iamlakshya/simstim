package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

func TestParseStartRequestBootSettings(t *testing.T) {
	validSHA := strings.Repeat("a", 64)
	makeRaw := func(extra string) []byte {
		base := fmt.Sprintf(
			`{"op":"start","session":"abcd2345","driver":"chv","vmm":%q,"kernel":%q,"tools":%q,"image":%q,"agents":%q,"tools_root_hash":%q,"tools_data_blocks":10,"image_root_hash":%q,"image_data_blocks":20,"cpus":2,"memory_mib":1024,"disk_max_gib":10`,
			validSHA, validSHA, validSHA, validSHA, validSHA, validSHA, validSHA,
		)
		if extra != "" {
			base += "," + extra
		}
		return []byte(base + "}")
	}

	got, err := parseStartRequest(makeRaw(`"keep_system":true,"sudo":true,"docker":true,"guest_home":"/home/dev","workspace_guest":"/src/app"`))
	if err != nil {
		t.Fatalf("parseStartRequest valid boot settings: %v", err)
	}
	if !got.Start.KeepSystem || !got.Start.Sudo || !got.Start.Docker {
		t.Fatalf("boot booleans = (%v,%v,%v), want (true,true,true)", got.Start.KeepSystem, got.Start.Sudo, got.Start.Docker)
	}
	if got.Start.GuestHome != "/home/dev" || got.Start.WorkspaceGuest != "/src/app" {
		t.Fatalf("guest paths = (%q,%q), want (/home/dev,/src/app)", got.Start.GuestHome, got.Start.WorkspaceGuest)
	}

	badCases := []struct {
		name  string
		extra string
	}{
		{"relative-home", `"guest_home":"home/dev"`},
		{"root-home", `"guest_home":"/"`},
		{"system-home", `"guest_home":"/etc/dev"`},
		{"relative-workspace", `"workspace_guest":"work/app"`},
		{"root-workspace", `"workspace_guest":"/"`},
		{"system-workspace", `"workspace_guest":"/etc/app"`},
		{"workspace-equals-home", `"guest_home":"/home/dev","workspace_guest":"/home/dev"`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseStartRequest(makeRaw(tc.extra)); err == nil {
				t.Fatalf("parseStartRequest accepted invalid %s", tc.name)
			}
		})
	}
}

func TestBuildFixedVMMJailForwardsInitArgs(t *testing.T) {
	validSHA := strings.Repeat("b", 64)
	req := startRequest{
		Op:              opStart,
		Session:         "abcd2345",
		VMM:             validSHA,
		Kernel:          validSHA,
		Tools:           validSHA,
		Image:           validSHA,
		Agents:          validSHA,
		ToolsRootHash:   validSHA,
		ToolsDataBlocks: 10,
		ImageRootHash:   validSHA,
		ImageDataBlocks: 20,
		CPUs:            2,
		MemoryMiB:       1024,
		DiskMaxGiB:      10,
		KeepSystem:      true,
		Sudo:            true,
		Docker:          true,
		GuestHome:       "/home/dev",
		WorkspaceGuest:  "/src/app",
	}
	wantHomeB64 := base64.RawURLEncoding.EncodeToString([]byte("/home/dev"))
	wantWSB64 := base64.RawURLEncoding.EncodeToString([]byte("/src/app"))
	wantTokens := []string{
		"--keep-system",
		"--sudo",
		"--docker",
		"--guest-home-b64 " + wantHomeB64,
		"--workspace-b64 " + wantWSB64,
	}

	for _, drv := range []string{chv.DriverName, firecracker.DriverName, nitro.DriverName} {
		t.Run(drv, func(t *testing.T) {
			r := req
			r.Driver = drv
			spec, cfgJSON, err := buildFixedVMMJail(vmmLaunchParams{
				Session:    "abcd2345",
				Driver:     drv,
				VMMPath:    "/store/vmm",
				KernelPath: "/store/kernel",
				ToolsPath:  "/store/tools",
				ImagePath:  "/store/image",
				AgentsPath: "/store/agents",
				SessionDir: "/vms/abcd2345",
				APISocket:  "/vms/abcd2345/vmm.sock",
				VsockSock:  "/vms/abcd2345/vsock.sock",
				DiskPath:   "/vms/abcd2345/session.disk",
				ConfigPath: "/vms/abcd2345/fc.json",
				Req:        r,
			})
			if err != nil {
				t.Fatalf("buildFixedVMMJail(%s): %v", drv, err)
			}
			var cmdline string
			if drv == chv.DriverName {
				cmdline = strings.Join(spec.Argv, " ")
			} else {
				var parsed struct {
					BootSource struct {
						BootArgs string `json:"boot_args"`
					} `json:"boot-source"`
				}
				if err := json.Unmarshal(cfgJSON, &parsed); err != nil {
					t.Fatalf("unmarshal %s config JSON: %v", drv, err)
				}
				cmdline = parsed.BootSource.BootArgs
			}
			for _, tok := range wantTokens {
				if !strings.Contains(cmdline, tok) {
					t.Errorf("%s boot cmdline missing %q: %s", drv, tok, cmdline)
				}
			}
		})
	}
}
