package supervisor

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func (s *Supervisor) classifierKeyName() string {
	if s.m == nil || s.m.Wall == nil {
		return ""
	}
	return s.m.Wall.ClassifierKey
}

func (s *Supervisor) isExposedSecret(name string) bool {
	return s.m != nil && s.m.Wall != nil && slices.Contains(s.m.Wall.ExposedSecrets, name)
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
