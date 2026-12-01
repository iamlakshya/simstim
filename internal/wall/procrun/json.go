package procrun

import (
	"encoding/json"
	"fmt"
	"os"
)

// ReadJSON reads dir/name via os.Root and decodes its JSON into dst.
func ReadJSON(dir, name string, dst any) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open dir %s: %w. Try: check that the directory still exists", dir, err)
	}
	defer root.Close()
	b, err := root.ReadFile(name)
	if err != nil {
		return fmt.Errorf("read %s: %w. Try: start a new session", name, err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return fmt.Errorf("decode %s: %w. Try: start a new session", name, err)
	}
	return nil
}
