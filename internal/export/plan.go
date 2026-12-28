// Package export writes what an admin applies elsewhere: the AgentShield
// plan, a shell script of `veilctl agent add` lines for the agents the
// registry does not know. Muster never runs it.
package export

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/safeout"
)

// Guard is the plan's first command: it stops unless the admin has said the
// plan was reviewed.
const Guard = `[ "${MUSTER_PLAN_REVIEWED:-}" = "yes" ] || { echo "Set MUSTER_PLAN_REVIEWED=yes after review." >&2; exit 2; }`

// veilName is what VEIL accepts as an agent, owner or role name.
var veilName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Plan is agentshield-plan.sh: one block per agent the AgentShield registry
// does not know (every agent when no registry was compared), by score then
// ID. A command is written only from words that pass safeout.ShellWord and
// VEIL's name rules; anything else about an agent is in a comment, through
// safeout.ShellComment. cat gives the suggested roles (nil: built-in).
func Plan(s report.Snapshot, cat *catalog.Catalog) []byte {
	if cat == nil {
		if c, err := catalog.Builtin(); err == nil {
			cat = c
		} else {
			cat = &catalog.Catalog{}
		}
	}
	s, foreign := s.OwnOnly()
	ix := index(s)
	var o strings.Builder
	o.WriteString("#!/bin/sh\n")
	o.WriteString("# Muster plan for tenant " + comment(s.Tenant) + ", census " + comment(s.TakenAt.UTC().Format(time.RFC3339)) + ".\n")
	o.WriteString("# Review every line. Nothing here has been applied.\n")
	if s.Registry == nil {
		o.WriteString("# No registry export was compared, so every agent is listed.\n")
	}
	if foreign > 0 {
		o.WriteString(fmt.Sprintf("# %d records of another tenant were left out; the caller gave the plan more than one tenant's data.\n", foreign))
	}
	o.WriteString("# Each -key is a placeholder: make the key on the agent's host with\n")
	o.WriteString("# veilctl agent keygen -out NAME.key and copy NAME.key.pub to ./keys/NAME.pub.\n")
	o.WriteString("set -eu\n")
	o.WriteString(Guard + "\n")

	agents := ix.candidates(s.Registry != nil)
	if len(agents) == 0 {
		o.WriteString("\n# No agent to register.\n")
	}
	used := map[string]bool{}
	for _, a := range agents {
		o.WriteString("\n")
		ix.block(&o, a, cat, used)
	}
	return []byte(o.String())
}

func comment(s string) string { return safeout.ShellComment(model.T(s)) }

type plan struct {
	byID     map[model.ID]model.Record
	agents   []*model.Agent
	score    map[model.ID]int
	findings map[model.ID][]model.Finding
	classes  map[model.ID][]model.Class
}

func index(s report.Snapshot) *plan {
	p := &plan{byID: map[model.ID]model.Record{}, score: map[model.ID]int{},
		findings: map[model.ID][]model.Finding{}, classes: map[model.ID][]model.Class{}}
	for _, r := range s.Records {
		p.byID[r.RecordID()] = r
		if a, ok := r.(*model.Agent); ok {
			p.agents = append(p.agents, a)
			if a.Score != nil {
				p.score[a.ID] = *a.Score
			}
		}
	}
	for _, sc := range s.Scores {
		p.score[sc.Agent] = sc.Value
	}
	for _, f := range s.Findings {
		if f.State != model.StateOpen {
			continue
		}
		if a := p.agentOf(f.Subject); a != "" {
			p.findings[a] = append(p.findings[a], f)
		}
	}
	for a := range p.findings {
		slices.SortFunc(p.findings[a], func(x, y model.Finding) int {
			return cmp.Or(cmp.Compare(y.Severity, x.Severity), cmp.Compare(x.Rule, y.Rule), cmp.Compare(x.ID, y.ID))
		})
	}
	has := map[model.ID]map[model.Class]bool{}
	for _, r := range s.Records {
		if c, ok := r.(*model.Capability); ok {
			if a := p.agentOf(c.Context); a != "" {
				if has[a] == nil {
					has[a] = map[model.Class]bool{}
				}
				has[a][c.Class] = true
			}
		}
	}
	for a, m := range has {
		for _, c := range model.Classes {
			if m[c] {
				p.classes[a] = append(p.classes[a], c)
			}
		}
	}
	return p
}

func (p *plan) agentOf(id model.ID) model.ID {
	for range 4 {
		switch r := p.byID[id].(type) {
		case *model.Agent:
			return r.ID
		case *model.Context:
			id = r.Agent
		case *model.Capability:
			id = r.Context
		case *model.Permission:
			id = r.Context
		case *model.Hook:
			id = r.Context
		case *model.Skill:
			id = r.Agent
		case *model.Credential:
			id = r.Agent
		default:
			return ""
		}
	}
	return ""
}

func (p *plan) candidates(compared bool) []*model.Agent {
	var out []*model.Agent
	for _, a := range p.agents {
		if a.Registry == model.RegistryKnown || compared && a.Registry != model.RegistryUnknown {
			continue
		}
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b *model.Agent) int {
		return cmp.Or(cmp.Compare(p.score[b.ID], p.score[a.ID]), cmp.Compare(a.ID, b.ID))
	})
	return out
}

func (p *plan) block(o *strings.Builder, a *model.Agent, cat *catalog.Catalog, used map[string]bool) {
	var principal model.Text
	if ow, ok := p.byID[a.Owner].(*model.Owner); ok {
		principal = ow.Principal
	}
	head := string(a.ID) + " " + a.Tool
	if a.Host != "" {
		head += " on " + string(a.Host)
	}
	o.WriteString("# " + comment(head))
	if !principal.IsZero() {
		o.WriteString(", owner " + safeout.ShellComment(principal))
	}
	o.WriteString("\n# name in the configuration: " + safeout.ShellComment(a.Name) + "\n")
	if fs := p.findings[a.ID]; len(fs) > 0 {
		f := fs[0]
		o.WriteString("# evidence: " + where(f.Evidence) + "; " + comment(f.Rule+" "+f.Severity.Name()) + "\n")
	} else if len(a.Evidence) > 0 {
		o.WriteString("# evidence: " + where(a.Evidence) + "\n")
	}
	keys := make([]string, 0, len(a.Modes))
	for k := range a.Modes {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		// free text stays in the report: a person runs this file
		v, ok := safeout.ShellWord(a.Modes[k])
		if !ok {
			v = "(see the report)"
		}
		o.WriteString("# mode " + comment(k) + ": " + v + "\n")
	}
	classes := p.classes[a.ID]
	role := cat.RoleFor(classes)
	names := make([]string, len(classes))
	for i, c := range classes {
		names[i] = string(c)
	}
	from := "no capabilities found"
	if len(names) > 0 {
		from = "from capabilities: " + strings.Join(names, ", ")
	}
	o.WriteString("# suggested role: " + comment(role.Name) + " (" + comment(from) + ")\n")

	if principal.IsZero() {
		o.WriteString("# skipped: no owner was found; register it by hand once one is known\n")
		return
	}
	owner, okOwner := safeout.ShellWord(principal)
	tool, okTool := safeout.ShellWord(model.T(a.Tool))
	local, _, _ := strings.Cut(owner, "@")
	name := local + "-" + tool
	id, okID := safeout.ShellWord(model.T(string(a.ID)))
	if !okOwner || !okTool || !okID || a.ID.Kind() != model.KindAgent || local == "" {
		o.WriteString("# skipped: name has characters outside the safe set\n")
		return
	}
	if used[name] {
		name += "-" + strings.TrimPrefix(id, "agt_")[:6]
	}
	// name is local-tool, so a name VEIL accepts has an owner VEIL accepts
	if !veilName.MatchString(name) || name == "unknown" || used[name] {
		o.WriteString("# skipped: name has characters outside the safe set\n")
		return
	}
	used[name] = true
	line := "veilctl agent add " + name + " -owner " + local
	if r, ok := safeout.ShellWord(model.T(role.Name)); ok && veilName.MatchString(r) {
		line += " -role " + r
	}
	line += " \\\n  -attr muster_id=" + id + " -attr source=muster -attr owner=" + owner +
		" -key ./keys/" + name + ".pub\n"
	o.WriteString(line)
}

// where is "path:line" of the first evidence, for a comment.
func where(es []model.Evidence) string {
	e := es[0]
	out := safeout.ShellComment(e.Path)
	if e.Line > 0 {
		out += fmt.Sprintf(":%d", e.Line)
	}
	return out
}
