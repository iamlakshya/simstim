package supervisor

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
)

// manifestWall returns the manifest's agent kind and current WallRecord pointer
// under s.mu. WallRecord values are replaced copy-on-write, so reading fields
// from the returned pointer after releasing s.mu is race-free.
func (s *Supervisor) manifestWall() (string, *host.WallRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		return "", nil
	}
	return s.m.Agent.Kind, s.m.Wall
}

func (s *Supervisor) classifierKeyName() string {
	_, wall := s.manifestWall()
	if wall == nil {
		return ""
	}
	return wall.ClassifierKey
}

func (s *Supervisor) isExposedSecret(name string) bool {
	_, wall := s.manifestWall()
	return wall != nil && slices.Contains(wall.ExposedSecrets, name)
}

func (s *Supervisor) armClassifierJudgeKey(received map[string]api.Secret) (string, error) {
	keyName := s.classifierKeyName()
	if keyName == "" {
		return "", nil
	}
	val, ok := received[keyName]
	if !ok || len(val) == 0 || s.egress == nil {
		return "", nil
	}
	jctx, jcancel := context.WithTimeout(context.Background(), 5*time.Second)
	err := s.egress.ArmJudgeKey(jctx, keyName, val)
	jcancel()
	if err != nil {
		return "", fmt.Errorf("arm classifier judge key in egress: %w", err)
	}
	return keyName, nil
}
