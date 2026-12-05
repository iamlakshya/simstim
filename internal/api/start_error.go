package api

// StartFailedData is carried in error.data when a session start fails after
// the session record already exists on the host.
type StartFailedData struct {
	ID      string `json:"id"`
	Address string `json:"address,omitempty"`
}
