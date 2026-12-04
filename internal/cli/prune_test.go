package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
)

func TestPruneCleansFolderSessionsAndDestroysOwnedSessionMachine(t *testing.T) {
	t.Run("pruning non-owner cleans folder session and keeps machine", func(t *testing.T) {
		var created *fakeE2BMachine
		newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
			created = m
			m.tr.Features = append(m.tr.Features, api.FeatureEvents)
			m.tr.Answers["sandbox.probe"] = gvisorProbe()
			m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 50, Arch: "amd64"}
			m.tr.Answers["prune"] = api.PruneResult{
				Sessions: []api.PruneSession{
					{ID: "child234", Name: "child", Action: "would_remove"},
					{ID: "child234", Name: "child", Action: "removed"},
				},
			}
			return nil
		})
		if _, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach"); err != nil {
			t.Fatalf("new --machine e2b: %v", err)
		}
		dir := t.TempDir()
		if err := client.RememberFolderSession(client.FolderSession{
			Folder:    dir,
			Agent:     "claude",
			Host:      "m-work",
			SessionID: "child234",
		}); err != nil {
			t.Fatalf("RememberFolderSession: %v", err)
		}
		keepDir := t.TempDir()
		if err := client.RememberFolderSession(client.FolderSession{
			Folder:    keepDir,
			Agent:     "claude",
			Host:      "m-work",
			SessionID: "abcd2342",
		}); err != nil {
			t.Fatalf("RememberFolderSession(owner): %v", err)
		}

		if _, stderr, err := runRootCLI(t, "prune", "-y", "m-work"); err != nil {
			t.Fatalf("prune -y m-work: %v\n%s", err, stderr)
		}
		if _, ok, err := client.LookupFolderSession(dir, "claude", "m-work"); err != nil || ok {
			t.Fatalf("pruned folder session survived: ok=%v err=%v", ok, err)
		}
		if _, ok, err := client.LookupFolderSession(keepDir, "claude", "m-work"); err != nil || !ok {
			t.Fatalf("unpruned owner folder session removed: ok=%v err=%v", ok, err)
		}
		created.mu.Lock()
		destroyed := slices.Contains(created.calls, "destroy")
		created.mu.Unlock()
		if destroyed {
			t.Fatalf("pruning non-owner destroyed session machine (calls=%v)", created.calls)
		}
		if _, err := client.FindHost("m-work"); err != nil {
			t.Fatalf("pruning non-owner forgot m-work: %v", err)
		}
	})

	t.Run("pruning owner destroys session machine and forgets host", func(t *testing.T) {
		var created *fakeE2BMachine
		newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
			created = m
			m.tr.Features = append(m.tr.Features, api.FeatureEvents)
			m.tr.Answers["sandbox.probe"] = gvisorProbe()
			m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 50, Arch: "amd64"}
			m.tr.Answers["prune"] = api.PruneResult{
				Sessions: []api.PruneSession{
					{ID: "abcd2342", Name: "work", Action: "would_remove"},
					{ID: "abcd2342", Name: "work", Action: "removed"},
				},
			}
			return nil
		})
		if _, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach"); err != nil {
			t.Fatalf("new --machine e2b: %v", err)
		}
		if _, stderr, err := runRootCLI(t, "prune", "-y", "m-work"); err != nil {
			t.Fatalf("prune -y m-work: %v\n%s", err, stderr)
		}
		created.mu.Lock()
		destroyed := slices.Contains(created.calls, "destroy")
		created.mu.Unlock()
		if !destroyed {
			t.Fatalf("pruning owner did not destroy session machine (calls=%v)", created.calls)
		}
		if _, err := client.FindHost("m-work"); err == nil {
			t.Fatal("pruning owner left m-work in hosts.toml")
		}
	})

	t.Run("surfaces corrupt folder-sessions cleanup error", func(t *testing.T) {
		newFakeE2BProvider(t, func(_ int, _ provider.Request, m *fakeE2BMachine) error {
			m.tr.Features = append(m.tr.Features, api.FeatureEvents)
			m.tr.Answers["sandbox.probe"] = gvisorProbe()
			m.tr.Answers["sandbox.prepare"] = api.PrepareResult{Level: api.LevelGVisor, Driver: "gvisor", BootMS: 50, Arch: "amd64"}
			m.tr.Answers["prune"] = api.PruneResult{
				Sessions: []api.PruneSession{
					{ID: "child234", Name: "child", Action: "would_remove"},
					{ID: "child234", Name: "child", Action: "removed"},
				},
			}
			return nil
		})
		if _, _, err := runRootCLI(t, "new", "--machine", "e2b", "--name", "work", "--detach"); err != nil {
			t.Fatalf("new --machine e2b: %v", err)
		}
		fsPath := filepath.Join(client.DefaultStore().StateDir(), "folder-sessions.json")
		if err := os.MkdirAll(filepath.Dir(fsPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fsPath, []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := runRootCLI(t, "prune", "-y", "m-work")
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "cleanup_failed" {
			t.Fatalf("prune with corrupt folder-sessions.json err = %#v, want cleanup_failed", err)
		}
	})
}
