package cli

import (
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestSessionCopyOptionsFollowMirroredPaths(t *testing.T) {
	plain := sessionCopyOptions(client.CopyOptions{}, &client.Session{Wall: &api.WallInfo{Level: api.LevelProcess}})
	if plain.RemoteHome != client.GuestHomeDir || !slices.Equal(plain.AllowedRemoteRoots, client.WalledCPRoots()) {
		t.Fatalf("plain walled session: home %q roots %v", plain.RemoteHome, plain.AllowedRemoteRoots)
	}

	mirrored := sessionCopyOptions(client.CopyOptions{}, &client.Session{Wall: &api.WallInfo{
		Level:          api.LevelProcess,
		GuestHome:      "/Users/me",
		WorkspaceGuest: "/Volumes/src/app",
	}})
	if mirrored.RemoteHome != "/Users/me" {
		t.Fatalf("mirrored ~/ expands to %q, want /Users/me", mirrored.RemoteHome)
	}
	for _, want := range []string{"/Users/me", "/Volumes/src/app", "/tmp"} {
		if !slices.Contains(mirrored.AllowedRemoteRoots, want) {
			t.Errorf("mirrored roots %v lack %s", mirrored.AllowedRemoteRoots, want)
		}
	}

	unwalled := sessionCopyOptions(client.CopyOptions{}, &client.Session{})
	if unwalled.RemoteHome != "" || unwalled.AllowedRemoteRoots != nil {
		t.Fatalf("unwalled session got walled limits: %+v", unwalled)
	}
}
