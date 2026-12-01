package supervisor

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/decoys"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/redact"
)

func (s *Supervisor) willRunEgress() bool {
	if s.opt.Egress != nil || s.opt.EgressStarter != nil {
		return true
	}
	if s.opt.EgressExe == "" || s.m == nil || s.m.Wall == nil || s.m.Wall.ShareNet {
		return false
	}
	d := s.m.Wall.Driver
	return d == "process" || d == "gvisor" || isMicroVMDriver(d)
}

// decoysEnabled reports whether this walled session start should generate and
// plant decoy credential files and arm egress tripwires (isolation spec 21.7,
// decision 0045).
func (s *Supervisor) decoysEnabled() bool {
	if s.m == nil || s.m.Wall == nil || s.m.Wall.Driver == "" || s.m.Wall.Driver == api.LevelNone || s.m.Wall.ShareNet {
		return false
	}
	if !s.willRunEgress() {
		return false
	}
	if s.m.Wall.Decoys != nil && !*s.m.Wall.Decoys {
		return false
	}
	if s.m.Policy != nil && s.m.Policy.Sandbox.Decoys != nil && !*s.m.Policy.Sandbox.Decoys {
		return false
	}
	for _, l := range s.m.Layers {
		if l.Sandbox != nil && l.Sandbox.Decoys != nil && !*l.Sandbox.Decoys {
			return false
		}
	}
	return true
}

// initDecoys generates fresh per-start decoy credentials in memory only
// (isolation spec 21.7 rules 1-2). Values are registered with the egress
// process as tripwires and files are passed to guest init on the start op.
func (s *Supervisor) initDecoys() error {
	if !s.decoysEnabled() {
		return nil
	}
	generated, err := decoys.Generate()
	if err != nil {
		return fmt.Errorf("generate decoys: %w", err)
	}
	tripwires := make([]egress.DecoyTripwire, 0, len(generated))
	files := make([]proto.DecoyFile, 0, len(generated))
	var rules []redact.Rule
	for _, g := range generated {
		tripwires = append(tripwires, egress.DecoyTripwire{
			Name:   g.Name,
			Values: g.Values,
			Hosts:  g.Hosts,
		})
		files = append(files, proto.DecoyFile{RelPath: g.RelPath, Content: g.Content})
		for _, v := range g.Values {
			if v != "" {
				rules = append(rules, redact.Rule{
					Needle: []byte(v),
					With:   []byte("[DECOY_" + strings.ToUpper(g.Name) + "]"),
				})
			}
		}
	}
	s.mu.Lock()
	s.decoyTripwires = tripwires
	s.decoyFiles = files
	if len(rules) > 0 {
		s.secretRules = append(s.secretRules, rules...)
	}
	s.mu.Unlock()
	return nil
}

func (s *Supervisor) clearDecoyFiles() {
	s.mu.Lock()
	clear(s.decoyFiles)
	s.decoyFiles = nil
	s.mu.Unlock()
}

func (s *Supervisor) clearDecoys() {
	s.mu.Lock()
	for i := range s.decoyTripwires {
		clear(s.decoyTripwires[i].Values)
	}
	clear(s.decoyTripwires)
	s.decoyTripwires = nil
	clear(s.decoyFiles)
	s.decoyFiles = nil
	s.mu.Unlock()
}

func (s *Supervisor) handleSecretMisuseAudit(ev egress.AuditEvent) {
	if ev.Rule != "decoy" && ev.Rule != "secret_misuse" {
		return
	}
	target := formatTargetHostPort(ev.Host, ev.Port)
	detail := strings.TrimSpace(ev.Why)
	if detail == "" {
		if ev.Rule == "decoy" {
			name := ev.Secret
			if name == "" {
				name = "unknown"
			}
			detail = fmt.Sprintf("decoy %s, sent to %s", name, ev.Host)
		} else {
			detail = "secret misuse at " + target
		}
	}
	cleanDetail := api.CleanText(detail, maxDetailRunes)

	if ev.Rule == "decoy" {
		s.audit.Record(AuditEntry{
			Event:   "decoy",
			Session: s.id,
			Detail:  cleanDetail,
		})
	}

	s.mu.Lock()
	if ev.Rule == "decoy" {
		s.m.DecoyUsed = true
		s.m.DecoyDetail = cleanDetail
		s.dirty = true
	}
	if s.alerts != nil {
		ae := s.makeAlert(alerts.SecretMisuse)
		ae.Reason = cleanDetail
		s.alerts.Notify(ae)
	}
	s.mu.Unlock()

	if ev.Rule == "decoy" {
		if err := s.save(false); err != nil {
			s.log.Warn("manifest not saved after decoy alert", "err", err)
		}
	}
	s.recordWatchEvent(api.WatchEvent{
		Event:  api.EventSecretMisuse,
		Target: target,
		Reason: cleanDetail,
		Detail: cleanDetail,
	})
}
