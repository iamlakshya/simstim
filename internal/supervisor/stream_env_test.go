package supervisor

import (
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
)

func TestSanitizeSSHExecEnvProtectsBoundSSHAndClassifierSecrets(t *testing.T) {
	s := &Supervisor{
		id: "abcd2345",
		m: &host.Manifest{
			ID: "abcd2345",
			Wall: &host.WallRecord{
				Level:          api.LevelProcess,
				Driver:         "process",
				BoundSecrets:   []api.SecretBind{{Name: "BOUND_KEY", Hosts: []string{"api.example.com"}}},
				ExposedSecrets: []string{"EXPOSED_KEY"},
				SSHKeys:        []string{"DEPLOY_KEY"},
				ClassifierKey:  "JUDGE_KEY",
			},
		},
	}

	in := map[string]string{
		"EXPOSED_KEY":        "allowed-val",
		"NORMAL_VAR":         "ok",
		"BOUND_KEY":          "real-bound-secret",
		"DEPLOY_KEY":         "private-ssh-key",
		"JUDGE_KEY":          "classifier-secret",
		brand.Env("SESSION"): "spoofed",
		"BAD=NAME":           "nope",
		"WITH_NUL":           "a\x00b",
	}
	got := s.sanitizeSSHExecEnv(in)
	if len(got) != 2 || got["EXPOSED_KEY"] != "allowed-val" || got["NORMAL_VAR"] != "ok" {
		t.Fatalf("sanitizeSSHExecEnv = %#v, want only EXPOSED_KEY and NORMAL_VAR", got)
	}
	if len(in) != 0 {
		t.Fatalf("input map was not cleared: %#v", in)
	}
}

func TestBuildStartReqUsesEffectiveLaunchArgv(t *testing.T) {
	s := &Supervisor{
		id: "abcd2345",
		m: &host.Manifest{
			ID:   "abcd2345",
			Name: "ci",
			Agent: host.AgentInfo{
				Kind:       "custom",
				Argv:       []string{"npm", "test"},
				Command:    []string{"npm", "test"},
				LaunchArgv: []string{"/bin/sh", "-c", "exec sleep 86400"},
			},
			Cwd: "/work",
		},
	}
	req, err := s.buildStartReq(nil, nil)
	if err != nil {
		t.Fatalf("buildStartReq: %v", err)
	}
	if !slices.Equal(req.Argv, []string{"/bin/sh", "-c", "exec sleep 86400"}) {
		t.Fatalf("StartReq.Argv = %q, want LaunchArgv placeholder", req.Argv)
	}
}
