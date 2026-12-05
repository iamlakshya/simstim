package api

// NoRoomData carries machine-readable admission figures on a no_room error so
// clients (such as `new --count`) can build the same Try: hint as host
// admission without parsing error prose.
type NoRoomData struct {
	Avail   int64      `json:"avail"`
	Needed  int64      `json:"needed,omitempty"`
	MicroVM bool       `json:"microvm,omitempty"`
	Facts   *HostFacts `json:"facts,omitempty"`
}
