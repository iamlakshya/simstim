// Package lima makes hosts that are local Lima VMs: Ubuntu LTS with systemd
// and sshd, reached with the system ssh through Lima's own generated SSH
// config. It shells out to limactl; Lima has no API.
package lima

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
)

const install = "Install Lima (https://lima-vm.io/docs/installation/), then run this again."

// Defaults for a new VM: small, and a sparse disk.
const (
	DefaultCPUs        = 2
	DefaultMemoryGiB   = 4
	DefaultDiskGiB     = 40
	DefaultMemoryBytes = DefaultMemoryGiB << 30
	DefaultDiskBytes   = DefaultDiskGiB << 30
	// Template is Lima's Ubuntu LTS template.
	Template = "template:ubuntu-lts"
	// DefaultIdleStop is how long a VM idles before it powers itself off.
	DefaultIdleStop = "30m"
)

// goos is the operating system of this computer. Tests change it.
var goos = runtime.GOOS

// Provider makes Lima VMs.
type Provider struct{}

// Name is "lima".
func (Provider) Name() string { return "lima" }

// instance is one line of `limactl list --json`.
type instance struct {
	Name          string `json:"name"`
	Status        string `json:"status"`
	Dir           string `json:"dir"`
	VMType        string `json:"vmType"`
	SSHConfigFile string `json:"sshConfigFile"`
	SSHAddress    string `json:"sshAddress"`
	SSHLocalPort  int    `json:"sshLocalPort"`
	CPUs          int    `json:"cpus"`
	Memory        int64  `json:"memory"`
	Disk          int64  `json:"disk"`
	Config        *struct {
		NestedVirtualization *bool `json:"nestedVirtualization"`
		NetworkOpts          struct {
			HostLoopback *bool `json:"hostLoopback"`
		} `json:"networkOpts"`
		Networks []struct {
			Lima string `json:"lima"`
		} `json:"networks"`
	} `json:"config"`
}

// find returns the instance called name, or nil when there is none.
func find(ctx context.Context, name string) (*instance, error) {
	out, err := provider.Exec(ctx, install, limaCommand(), "list", "--json")
	if err != nil {
		return nil, err
	}
	return parseList(out, name)
}

// parseList reads the NDJSON of `limactl list --json`: one object per line.
func parseList(out []byte, name string) (*instance, error) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var in instance
		if err := json.Unmarshal(line, &in); err != nil {
			return nil, fmt.Errorf("read limactl list: %w", err)
		}
		if in.Name == name {
			return &in, nil
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read limactl's list: %w", err)
	}
	return nil, nil
}

// CreateArgs are the limactl arguments that make the VM on the operating
// system named system, as runtime.GOOS names it. --plain turns off the
// home-folder mount and the forwarding of every guest port to this machine.
// On macOS, --vm-type=vz wins over any vmType in the user's default.yaml so
// that hostLoopback can close the loopback path, and --nested-virt asks Lima
// to run Apple's own nesting check when the VM starts.
func CreateArgs(inst string, req provider.Request, system string) []string {
	cpus, mem, disk := req.CPUs, req.Memory, req.Disk
	if cpus <= 0 {
		cpus = DefaultCPUs
	}
	if mem <= 0 {
		mem = DefaultMemoryBytes
	}
	if disk <= 0 {
		disk = DefaultDiskBytes
	}
	args := []string{"create", "--tty=false", "--name=" + inst, "--plain"}
	if system == "darwin" {
		args = append(args, "--vm-type=vz", "--set=.networkOpts.hostLoopback = false", "--nested-virt")
	}
	args = append(args, provisionSetArg())
	return append(args, fmt.Sprintf("--cpus=%d", cpus), "--memory="+formatGiB(mem), "--disk="+formatGiB(disk), Template)
}

// formatGiB writes bytes in GiB for limactl's --memory and --disk flags,
// which take a floating-point number of GiB. Whole GiB print without a point.
func formatGiB(bytes int64) string {
	if bytes%(1<<30) == 0 {
		return strconv.FormatInt(bytes>>30, 10)
	}
	return strconv.FormatFloat(float64(bytes)/float64(1<<30), 'f', -1, 32)
}

// Create makes and starts the VM, and returns the host that reaches it
// through Lima's ssh.config.
func (Provider) Create(ctx context.Context, req provider.Request) (client.Host, error) {
	out := req.Out
	if out == nil {
		out = io.Discard
	}
	if err := checkVersion(ctx); err != nil {
		return client.Host{}, err
	}
	inst := provider.MachineName(req.Name)
	if err := CheckSocketPath(inst); err != nil {
		return client.Host{}, err
	}
	if in, err := find(ctx, inst); err != nil {
		return client.Host{}, err
	} else if in != nil {
		return client.Host{}, &client.UserError{Msg: "Lima already has an instance called " + inst, Hint: "Pick another name, or delete the instance with " + quotedLimaCommand() + " delete " + client.ShellQuote(inst) + ".", Code: "instance_exists"}
	}
	if goos != "darwin" {
		fmt.Fprintf(out, "  ! Lima with QEMU cannot stop %s from reaching this machine's loopback services.\n", req.Name)
		fmt.Fprintf(out, "    Try: Run untrusted work on a remote host: %s host add.\n", brand.Name)
	}
	args := CreateArgs(inst, req, goos)
	fmt.Fprintf(out, "  Creating the VM: limactl %s\n", shellLine(args))
	if _, err := provider.Exec(ctx, install, limaCommand(), args...); err != nil {
		return client.Host{}, err
	}
	if goos == "darwin" {
		if err := checkClosed(ctx, inst); err != nil {
			return client.Host{}, err
		}
	}
	if discarded, err := startNew(ctx, out, req.Name, inst); err != nil {
		if discarded {
			return client.Host{}, err
		}
		return client.Host{}, rollbackCreate(ctx, inst, false, err)
	}
	autostartMode := ""
	if req.Autostart != "" && req.Autostart != AutostartOff {
		var aerr error
		autostartMode, aerr = EnableAutostart(ctx, out, inst, req.Autostart, req.AutostartExplicit, req.Interactive)
		if aerr != nil {
			return client.Host{}, rollbackCreate(ctx, inst, true, aerr)
		}
	}
	in, err := find(ctx, inst)
	if err != nil {
		return client.Host{}, rollbackCreate(ctx, inst, autostartMode != "", err)
	}
	if in == nil || in.SSHConfigFile == "" {
		err := fmt.Errorf("limactl did not report the SSH config of %s", inst)
		return client.Host{}, rollbackCreate(ctx, inst, autostartMode != "", err)
	}
	idle := req.IdleStop
	if idle == "" {
		idle = DefaultIdleStop
	}
	return client.Host{
		Name: req.Name, SSH: sshAlias(inst), SSHConfig: in.SSHConfigFile,
		Machine: &client.Machine{Provider: "lima", ID: inst, IdleStop: idle, Autostart: autostartMode},
	}, nil
}

// shellLine is args as they would be typed in a shell, for the progress
// lines.
func shellLine(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = client.ShellQuote(a)
	}
	return strings.Join(q, " ")
}

// rollbackCreate tears down a half-created VM (and any autostart registration)
// when Create fails before handing the host over. When ctx is already cancelled,
// cancellation cleanup belongs to the caller (onboard.Create). Any cleanup
// error is joined alongside origErr so callers keep the original error type.
func rollbackCreate(ctx context.Context, inst string, disableAutostart bool, origErr error) error {
	if ctx.Err() != nil {
		return origErr
	}
	var cleanErrs []error
	if disableAutostart {
		if err := DisableAutostart(ctx, inst); err != nil {
			cleanErrs = append(cleanErrs, err)
		}
	}
	if _, err := provider.Exec(ctx, install, limaCommand(), "delete", "--force", inst); err != nil {
		cleanErrs = append(cleanErrs, err)
	}
	if len(cleanErrs) == 0 {
		return origErr
	}
	return fmt.Errorf("%w (also failed to clean up %s: %w)", origErr, inst, errors.Join(cleanErrs...))
}

// discard deletes a VM that Create made but cannot hand over, so that no
// VM is left that no host names. The error says what went wrong, and hint
// what to try next (an imperative sentence ending with a full stop).
func discard(ctx context.Context, inst, problem, hint string) error {
	if _, err := provider.Exec(ctx, install, limaCommand(), "delete", "--force", inst); err != nil {
		return &client.UserError{
			Msg:  fmt.Sprintf("%s, and host create could not delete it: %v", problem, err),
			Hint: "Run " + quotedLimaCommand() + " delete --force " + client.ShellQuote(inst) + ", then " + lowerLead(hint),
			Code: "lima_vm",
		}
	}
	return &client.UserError{Msg: problem + ", so host create deleted it", Hint: hint, Code: "lima_vm"}
}

// lowerLead lowercases a leading ASCII capital letter when joining an
// imperative sentence after ", then ".
func lowerLead(s string) string {
	if len(s) > 0 && s[0] >= 'A' && s[0] <= 'Z' {
		return string(s[0]+'a'-'A') + s[1:]
	}
	return s
}

// sshAlias is the Host that Lima's ssh.config defines for an instance.
func sshAlias(inst string) string { return "lima-" + inst }

// Open returns the lifecycle of a VM this provider made.
func (Provider) Open(h client.Host) (client.Lifecycle, error) {
	return &vm{h: h, inst: h.Machine.ID}, nil
}

// WaitReady waits until h's Lima VM is running and its SSH port answers,
// returning h with its refreshed SSHConfig path.
func (Provider) WaitReady(ctx context.Context, h client.Host) (client.Host, error) {
	if h.Machine == nil || h.Machine.ID == "" {
		return h, nil
	}
	in, err := waitReady(ctx, h.Machine.ID, "")
	if err != nil {
		return client.Host{}, err
	}
	if in != nil && in.SSHConfigFile != "" {
		h.SSHConfig = in.SSHConfigFile
	}
	return h, nil
}

type vm struct {
	h    client.Host
	inst string
	// mu guards last, which Status updates while the VM is running so that
	// Transport need not ask again.
	mu   sync.Mutex
	last *instance
}

// Status maps Lima's status to the client's machine states.
func (v *vm) Status(ctx context.Context) (string, error) {
	in, err := find(ctx, v.inst)
	if err != nil {
		return "", err
	}
	if in == nil {
		return client.MachineMissing, nil
	}
	st := state(in.Status)
	if st == client.MachineRunning {
		v.mu.Lock()
		v.last = in
		v.mu.Unlock()
	}
	return st, nil
}

func state(s string) string {
	switch s {
	case "Running":
		return client.MachineRunning
	case "Installing", "":
		return client.MachineStarting
	default: // Stopped, Broken, Uninitialized: start tries again
		return client.MachineStopped
	}
}

// Start boots the VM and returns when Lima says SSH works.
func (v *vm) Start(ctx context.Context) error {
	return startVM(ctx, v.inst)
}

// Stop shuts the VM down. Its disk stays.
func (v *vm) Stop(ctx context.Context) error {
	_, err := provider.Exec(ctx, install, limaCommand(), "stop", v.inst)
	return err
}

// Destroy unregisters any autostart entry, then deletes the VM and its disk.
func (v *vm) Destroy(ctx context.Context) error {
	if err := DisableAutostart(ctx, v.inst); err != nil {
		return err
	}
	in, err := find(ctx, v.inst)
	if err != nil || in == nil {
		return err
	}
	_, err = provider.Exec(ctx, install, limaCommand(), "delete", "--force", v.inst)
	return err
}

// Transport is the system ssh, through the client's generated config, which
// includes Lima's ssh.config. The config is read again on each start,
// because Lima may pick a new local port.
func (v *vm) Transport(ctx context.Context, interactive bool) (client.Transport, error) {
	h := v.h
	v.mu.Lock()
	in := v.last
	v.mu.Unlock()
	if in == nil {
		var err error
		in, err = find(ctx, v.inst)
		if err != nil {
			return nil, err
		}
	}
	if in != nil && in.SSHConfigFile != "" {
		h.SSHConfig = in.SSHConfigFile
	}
	if h.SSH == "" {
		h.SSH = sshAlias(v.inst)
	}
	return &client.SSH{Host: h, Interactive: interactive}, nil
}
