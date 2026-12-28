package analysis

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// legResult is one trifecta leg with the capabilities and reasons behind it.
type legResult struct {
	state   model.LegState
	because []model.ID
	why     []string
}

func (l legResult) leg() model.Leg { return model.Leg{State: l.state, Because: l.because} }

func (l *legResult) set(s model.LegState, c *capInfo, why string) {
	if l.state == model.LegYes && s != model.LegYes {
		return
	}
	if s == model.LegYes && l.state != model.LegYes {
		l.because, l.why = nil, nil
	}
	l.state = s
	if c != nil {
		l.because = append(l.because, c.ID)
	}
	l.why = append(l.why, why)
}

func (ci capInfo) describe(extra ...string) string {
	parts := append([]string{string(ci.Class), string(ci.Autonomy)}, extra...)
	if ci.ifEnabled {
		parts = append(parts, "if enabled")
	}
	return fmt.Sprintf("%s (%s)", ci.tool, strings.Join(parts, ", "))
}

// sandboxNoNetwork: the sandbox stops processes reaching the network.
func sandboxNoNetwork(s model.Sandbox) bool {
	return s == model.SandboxReadOnly || s == model.SandboxWorkspaceWriteNoNetwork
}

func fromServer(c *capInfo) bool {
	return slices.ContainsFunc(c.DerivedFrom, func(id model.ID) bool { return id.Kind() == model.KindMcpServer })
}

// trifecta computes the three legs and the verdict.
//
// P: private data. U: untrusted input. X: a way out. A sandbox limits writes
// and the network, not reads, so code execution makes P possible in any
// sandbox; it counts for X only when the network is open.
func (w *world) trifecta(ca *ctxAnalysis) {
	var p, u, x legResult
	remoteActive := false
	for _, s := range ca.servers {
		if s.s.Transport.Remote() {
			remoteActive = true
		}
	}
	netOpen := !sandboxNoNetwork(ca.c.Sandbox) || remoteActive
	order := make([]*capInfo, len(ca.caps))
	for i := range ca.caps {
		order[i] = &ca.caps[i]
	}
	slices.SortStableFunc(order, func(a, b *capInfo) int {
		return cmp.Or(cmp.Compare(a.tool, b.tool), cmp.Compare(a.Class, b.Class), cmp.Compare(a.ID, b.ID))
	})
	for _, c := range order {
		if c.Autonomy == model.Deny {
			continue
		}
		switch c.Class {
		case model.ReadPrivateData:
			if !c.public {
				p.set(model.LegYes, c, c.describe())
			}
		case model.ExecuteCode:
			p.set(model.LegPossible, c, c.describe("can read files"))
			// A server's own code does not run inside the agent's sandbox.
			if netOpen || ca.product == "claude-code" && fromServer(c) {
				x.set(model.LegYes, c, c.describe("network open"))
				ca.xSupport = append(ca.xSupport, *c)
			}
		case model.UnknownTools:
			p.set(model.LegPossible, c, c.describe())
			u.set(model.LegPossible, c, c.describe())
			x.set(model.LegPossible, c, c.describe())
		case model.IngestUntrusted:
			u.set(model.LegYes, c, c.describe())
		case model.CommunicateOut:
			x.set(model.LegYes, c, c.describe())
			ca.xSupport = append(ca.xSupport, *c)
		case model.WriteData:
			if c.shared {
				x.set(model.LegPossible, c, c.describe("where others read"))
			}
		}
	}
	if ca.ciSemi {
		u.set(model.LegPossible, nil, "pull_request trigger (same-repository authors)")
	}
	for _, s := range ca.skillsU {
		u.set(model.LegPossible, nil, "skill "+s.Name.Raw()+" from a source not on the allow list")
	}
	for _, l := range []*legResult{&p, &u, &x} {
		if l.state == "" {
			l.state = model.LegNo
		}
	}
	if x.state == model.LegYes {
		var keep []capInfo
		for _, c := range ca.xSupport {
			if c.Autonomy == model.AutonomyUnknown {
				ca.unknownA = true
			}
			keep = append(keep, c)
		}
		ca.xSupport = keep
	} else {
		ca.xSupport = nil
	}
	ca.legs = [3]legResult{p, u, x}
	n, yes := 0, 0
	for _, l := range ca.legs {
		if l.state != model.LegNo {
			n++
		}
		if l.state == model.LegYes {
			yes++
		}
	}
	switch {
	case yes == 3:
		ca.verdict = model.VerdictTrifecta
	case n == 3:
		ca.verdict = model.VerdictTrifectaPossible
	case n == 2:
		ca.verdict = model.VerdictTwoLegs
	default:
		ca.verdict = model.VerdictNone
	}
}

// legsText is the explanation of the three legs.
func (ca *ctxAnalysis) legsText() string {
	var b strings.Builder
	for i, name := range []string{"P", "U", "X"} {
		l := ca.legs[i]
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "%s %s", name, l.state)
		if len(l.why) > 0 {
			b.WriteString(": " + strings.Join(l.why, ", "))
		}
	}
	return b.String()
}

// xAutonomous reports whether an X capability runs without asking.
func (ca *ctxAnalysis) xAutonomous() bool {
	for _, c := range ca.xSupport {
		if c.Autonomy == model.Autonomous {
			return true
		}
	}
	return false
}
