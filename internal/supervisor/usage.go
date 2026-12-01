package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/proto"
)

// handleEgressUsageAndBudget folds model token usage from egress audit events
// into the session's trusted manifest (copy-on-write so shallow manifest copies
// never race) and raises the model_budget alert once per configured token cap
// (isolation spec 17.8 and 10.8).
func (s *Supervisor) handleEgressUsageAndBudget(ev egress.AuditEvent) {
	if ev.Usage == nil && ev.Rule != "model_budget" {
		return
	}
	needSave := false
	s.mu.Lock()
	if ev.Usage != nil {
		next := s.m.Usage.Clone()
		if next == nil {
			next = &api.SessionUsage{}
		}
		if next.ByModel == nil {
			next.ByModel = map[string]api.TokenUsage{}
		}
		api.AddUsage(&next.Total, *ev.Usage)
		model := ev.Usage.Model
		if model == "" {
			model = "unknown"
		}
		cur := next.ByModel[model]
		cur.Model = model
		api.AddUsage(&cur, *ev.Usage)
		next.ByModel[model] = cur
		if ev.BudgetLimit > 0 {
			next.Budget = ev.BudgetLimit
		} else if s.m.Wall != nil && s.m.Wall.ModelBudget > 0 {
			next.Budget = s.m.Wall.ModelBudget
		}
		s.m.Usage = next
		needSave = true
	}
	if ev.Rule == "model_budget" {
		if ev.BudgetLimit > 0 {
			next := s.m.Usage.Clone()
			if next == nil {
				next = &api.SessionUsage{}
			}
			next.Budget = ev.BudgetLimit
			s.m.Usage = next
		}
		if !s.budgetAlerted || (ev.BudgetLimit > 0 && ev.BudgetLimit != s.budgetAlertLimit) {
			s.budgetAlerted = true
			s.budgetAlertLimit = ev.BudgetLimit
			s.alertModelBudget(ev.BudgetUsed, ev.BudgetLimit)
		}
	}
	s.mu.Unlock()

	if needSave {
		if err := s.save(false); err != nil {
			s.log.Warn("manifest usage not saved", "err", err)
		}
	}
}

// alertModelBudget sends the model_budget alert. Caller holds s.mu.
func (s *Supervisor) alertModelBudget(used, limit int64) {
	if s.alerts == nil {
		return
	}
	ev := s.makeAlert(alerts.ModelBudget)
	if limit > 0 {
		ev.Usage = fmt.Sprintf("%d of %d tokens", used, limit)
	}
	s.alerts.Notify(ev)
}

func (s *Supervisor) handleUsage(w *proto.Writer, req proto.Request) {
	if s.egress != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		summary, err := s.egress.Usage(ctx)
		cancel()
		if err == nil {
			res, _ := json.Marshal(summary)
			_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			return
		}
	}
	s.mu.Lock()
	var u api.SessionUsage
	if s.m.Usage != nil {
		u = *s.m.Usage.Clone()
	}
	s.mu.Unlock()
	res, _ := json.Marshal(u)
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
}
