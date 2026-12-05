package launch

// Wire protocol op names accepted by the root-owned slot launcher (isolation
// spec 14.4.6, 21.9, decision 0043).
const (
	OpUpdate  = "update"
	OpStore   = "store"
	OpPrepare = "prepare"
	OpStart   = "start"
	OpKill    = "kill"
	OpCopy    = "copy"
	OpDestroy = "destroy"
	OpPrune   = "prune"
	OpSlots   = "slots"
)

// UpdateRequest asks the launcher to verify and install a newer signed release.
type UpdateRequest struct {
	Op       string `json:"op"`
	MetaSize int64  `json:"meta_size"`
	SigSize  int64  `json:"sig_size"`
	Size     int64  `json:"size"`
}

// StoreRequest asks the launcher to ingest a content-addressed runtime file.
type StoreRequest struct {
	Op     string `json:"op"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// StartRequest is the closed JSON request for op `start` (spec 21.9).
type StartRequest struct {
	Op              string `json:"op"`
	Session         string `json:"session"`
	Driver          string `json:"driver"`
	VMM             string `json:"vmm"`
	Kernel          string `json:"kernel"`
	Tools           string `json:"tools"`
	Image           string `json:"image"`
	Agents          string `json:"agents"`
	ToolsRootHash   string `json:"tools_root_hash"`
	ToolsDataBlocks uint64 `json:"tools_data_blocks"`
	ImageRootHash   string `json:"image_root_hash"`
	ImageDataBlocks uint64 `json:"image_data_blocks"`
	CPUs            int    `json:"cpus"`
	MemoryMiB       int64  `json:"memory_mib"`
	DiskMaxGiB      int64  `json:"disk_max_gib"`
	KeepSystem      bool   `json:"keep_system,omitempty"`
	Sudo            bool   `json:"sudo,omitempty"`
	Docker          bool   `json:"docker,omitempty"`
	GuestHome       string `json:"guest_home,omitempty"`
	WorkspaceGuest  string `json:"workspace_guest,omitempty"`
}

// SessionRequest carries a session ID for `prepare`, `kill`, or `destroy`.
type SessionRequest struct {
	Op      string `json:"op"`
	Session string `json:"session"`
}

// CopyRequest clones or copies a session or checkpoint disk inside vms/.
type CopyRequest struct {
	Op   string `json:"op"`
	From string `json:"from"`
	To   string `json:"to"`
}

// PruneRequest removes unreferenced store entries older than the prune grace.
type PruneRequest struct {
	Op   string   `json:"op"`
	Keep []string `json:"keep"`
}

// SlotsRequest queries all slot statuses.
type SlotsRequest struct {
	Op string `json:"op"`
}

// SlotInfo is one slot status entry returned by op `slots` (spec 21.9).
type SlotInfo struct {
	Slot        string `json:"slot"`
	Index       int    `json:"index"`
	InUse       bool   `json:"in_use"`
	Session     string `json:"session,omitempty"`
	OwnerUID    int    `json:"owner_uid,omitempty"`
	Quarantined bool   `json:"quarantined,omitempty"`
}

// Response is the single JSON line returned by /usr/local/libexec/<brand>/launch.
type Response struct {
	OK      bool       `json:"ok"`
	Code    string     `json:"code,omitempty"`
	Error   string     `json:"error,omitempty"`
	Version string     `json:"version,omitempty"`
	SHA256  string     `json:"sha256,omitempty"`
	Slot    string     `json:"slot,omitempty"`
	PID     int        `json:"pid,omitempty"`
	VMsDir  string     `json:"vms_dir,omitempty"`
	Cgroup  string     `json:"cgroup,omitempty"`
	Slots   []SlotInfo `json:"slots,omitempty"`
	Removed int        `json:"removed,omitempty"`
}
