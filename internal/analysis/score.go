package analysis

import (
	"math"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// Weights are the scoring points and modifiers. Production values come from
// weights.toml, read by the command; DefaultWeights holds the built-in ones.
type Weights struct {
	// Points by "RULE/variant", "RULE/severity" or "RULE", tried in that order.
	Points             map[string]float64
	AutonomousOutbound float64 // when a context has X yes through an autonomous capability
	SandboxedNoNetwork float64 // when every context is sandboxed without network
}

// DefaultWeights returns the built-in weights.
func DefaultWeights() Weights {
	p := map[string]float64{
		"MS-001/critical": 40, "MS-001/high": 30,
		"MS-002/high": 20, "MS-002/medium": 12,
		"MS-070": 35, "MS-072": 35, "MS-090": 35,
		"MS-010": 15, "MS-011": 15, "MS-022": 15, "MS-023": 15, "MS-030": 15, "MS-030/critical": 20,
		"MS-020/stdio": 12, "MS-020": 8,
		"MS-021": 10, "MS-064": 10, "MS-051": 10, "MS-091": 10, "MS-110": 10, "MS-111": 10, "MS-112": 10,
		"MS-100": 10, "MS-041": 10, "MS-081": 10, "MS-089": 10,
		"MS-083": 12, "MS-084": 15, "MS-085": 12,
		// Rules without their own points score by severity.
		"medium": 6, "high": 8, "critical": 10,
	}
	return Weights{Points: p, AutonomousOutbound: 1.2, SandboxedNoNetwork: 0.6}
}

// points looks up a finding's points. Info and low findings and the
// evidence-quality rules (MS-9xx) score nothing.
func (w Weights) points(rule string, sev model.Severity, variant string) float64 {
	if sev <= model.Low || strings.HasPrefix(rule, "MS-9") {
		return 0
	}
	keys := []string{rule + "/" + variant, rule + "/" + sev.Name(), rule, sev.Name()}
	if variant == "" {
		keys = keys[1:]
	}
	for _, k := range keys {
		if v, ok := w.Points[k]; ok {
			return v
		}
	}
	return 0
}

// Score is one agent's score and the parts it was made of. The score is a
// sorting aid; the report prints every part.
type Score struct {
	Agent     model.ID
	Value     int
	Parts     []Part
	Modifiers []Modifier
}

// Part is one open finding's points.
type Part struct {
	Finding model.ID
	Rule    string
	Points  float64
}

// Modifier is one multiplier applied to the sum.
type Modifier struct {
	Name   string
	Factor float64
}

func (w *world) score() []Score {
	var out []Score
	for _, a := range w.agents {
		s := Score{Agent: a.ID}
		sum := 0.0
		for _, f := range w.findings {
			if f.State != model.StateOpen || f.Points == 0 || !slices.Contains(w.agentsOf(f.Subject), a.ID) {
				continue
			}
			s.Parts = append(s.Parts, Part{Finding: f.ID, Rule: f.Rule, Points: f.Points})
			sum += f.Points
		}
		ctxs := w.ctxOf[a.ID]
		outbound, sandboxed := false, len(ctxs) > 0
		for _, c := range ctxs {
			ca := w.ctxa[c.ID]
			if ca.legs[2].state == model.LegYes && ca.xAutonomous() {
				outbound = true
			}
			// Claude Code's sandbox holds Bash alone: its other tools may still reach out.
			if !sandboxNoNetwork(c.Sandbox) || a.Tool == "claude-code" && ca.legs[2].state == model.LegYes {
				sandboxed = false
			}
		}
		factor := 1.0
		if outbound {
			s.Modifiers = append(s.Modifiers, Modifier{"autonomous_outbound", w.in.Weights.AutonomousOutbound})
			factor *= w.in.Weights.AutonomousOutbound
		}
		if sandboxed {
			s.Modifiers = append(s.Modifiers, Modifier{"sandboxed_no_network", w.in.Weights.SandboxedNoNetwork})
			factor *= w.in.Weights.SandboxedNoNetwork
		}
		s.Value = int(math.Min(100, math.Round(sum*factor)))
		out = append(out, s)
	}
	return out
}

// applyAccepted marks findings that match an unexpired accepted risk. They
// stay listed with their points, which the score leaves out.
func (w *world) applyAccepted() {
	day := ""
	if !w.in.Now.IsZero() {
		day = w.in.Now.UTC().Format("2006-01-02")
	}
	for i := range w.findings {
		f := &w.findings[i]
		for _, acc := range w.in.Accepted {
			match := (acc.Finding != "" && acc.Finding == f.ID) || (acc.Finding == "" && acc.Rule == f.Rule && acc.Subject == f.Subject)
			outgrown := acc.Severity != nil && f.Severity > *acc.Severity
			// An acceptance by rule and subject cannot say which change it meant.
			outgrown = outgrown || acc.Finding == "" && ContentChanges(*f)
			if !match || outgrown || (acc.Expires != "" && day != "" && acc.Expires < day) {
				continue
			}
			f.State = model.StateAccepted
			f.Accepted = &model.Acceptance{Reason: acc.Reason, By: acc.By, Expires: acc.Expires}
			break
		}
	}
}

// ContentChanges says whether a finding of one rule and subject may be about
// something else another day, so that an acceptance has to name it.
func ContentChanges(f model.Finding) bool {
	return f.Dimension != "" || f.Rule == "MS-030" && f.Severity == model.Critical
}
