package guest

import (
	"fmt"
	"os"
	"path"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// applyStartDecoys writes the supervisor's freshly generated decoy credential
// files into the sandbox's HOME directory with mode 0600, without following
// symlinks (isolation spec 21.7).
func applyStartDecoys(a StartReq, env []string) error {
	if len(a.DecoyFiles) == 0 {
		return nil
	}
	rawHome := envLookup(env, "HOME")
	if rawHome == "" {
		rawHome = guestHomeDir()
	}
	return WriteDecoyFiles(rawHome, a.DecoyFiles)
}

// WriteDecoyFiles writes files under rawHome inside an os.Root with mode 0600
// (and parent directories mode 0700). Only paths declared in the embedded
// proto.DecoyPaths() table are accepted.
func WriteDecoyFiles(rawHome string, files []proto.DecoyFile) error {
	if len(files) == 0 {
		return nil
	}
	homeDir, err := api.CheckGuestHomePath(rawHome)
	if err != nil {
		return fmt.Errorf("guest decoys: invalid home %q: %w", rawHome, err)
	}
	allowedPaths, err := proto.DecoyPaths()
	if err != nil {
		return fmt.Errorf("guest decoys: load table: %w", err)
	}
	allowed := make(map[string]bool, len(allowedPaths))
	for _, p := range allowedPaths {
		allowed[p] = true
	}
	cleanPaths := make([]string, len(files))
	for i, f := range files {
		clean, err := proto.ValidateDecoyRelPath(f.RelPath)
		if err != nil {
			return fmt.Errorf("guest decoys: %w", err)
		}
		if !allowed[clean] {
			return fmt.Errorf("guest decoys: %q is not a declared decoy path. Try: update the host helper", clean)
		}
		cleanPaths[i] = clean
	}
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return fmt.Errorf("guest decoys: create home %s: %w", homeDir, err)
	}
	root, err := os.OpenRoot(homeDir)
	if err != nil {
		return fmt.Errorf("guest decoys: open home %s: %w", homeDir, err)
	}
	defer root.Close()

	for i, f := range files {
		if err := writeDecoyFileInRoot(root, cleanPaths[i], []byte(f.Content)); err != nil {
			return err
		}
	}
	return nil
}

func writeDecoyFileInRoot(root *os.Root, rel string, data []byte) error {
	if dir := path.Dir(rel); dir != "." && dir != "" {
		if err := mkdirAllRoot(root, dir); err != nil {
			return err
		}
	}
	if fi, err := root.Lstat(rel); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("guest decoys: %s is not a regular file", rel)
	}
	tmp := rel + ".decoy-tmp"
	if err := root.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("guest decoys: write %s: %w", rel, err)
	}
	if err := root.Rename(tmp, rel); err != nil {
		_ = root.Remove(tmp)
		return fmt.Errorf("guest decoys: install %s: %w", rel, err)
	}
	return nil
}
