package analysis

import (
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// trustedTriggers are workflow events only people with write access can
// cause. pull_request is semi-trusted: fork pull requests get no secrets and
// a read token, so only same-repository authors reach the job. Every other
// event, including one Muster does not know, is untrusted.
var trustedTriggers = map[string]bool{"push": true, "schedule": true, "workflow_dispatch": true, "workflow_call": true,
	"release": true, "create": true, "delete": true, "merge_group": true, "deployment": true, "deployment_status": true,
	"page_build": true, "registry_package": true, "status": true, "check_run": true, "check_suite": true, "label": true,
	"project": true, "project_card": true, "project_column": true, "branch_protection_rule": true,
	"repository_dispatch": true}

// ciFacts is the CI job information carried in Agent.Modes.
type ciFacts struct {
	triggers  []string
	untrusted []string
	semi      bool
	secrets   []string // other than GITHUB_TOKEN
	perms     string   // as written
	write     bool     // the job token may write (a write scope, write-all, or unset)
	unset     bool
	uses      []string
	guard     bool
}

func lines(v string) []string {
	var out []string
	for _, l := range strings.Split(v, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func ciOf(a *model.Agent) ciFacts {
	var f ciFacts
	t, _ := mode(a, nil, model.ModeCITriggers)
	for _, e := range lines(t.val) {
		e = strings.ToLower(e)
		f.triggers = append(f.triggers, e)
		switch {
		case trustedTriggers[e]:
		case e == "pull_request":
			f.semi = true
		default:
			f.untrusted = append(f.untrusted, e)
		}
	}
	s, _ := mode(a, nil, model.ModeCISecrets)
	for _, e := range lines(s.val) {
		e = strings.TrimPrefix(e, "secrets.")
		if !strings.EqualFold(e, "GITHUB_TOKEN") {
			f.secrets = append(f.secrets, e)
		}
	}
	p, ok := mode(a, nil, model.ModeCIPermissions)
	f.perms = strings.TrimSpace(p.val)
	switch pv := norm(f.perms); {
	case !ok || pv == "" || pv == "unset":
		f.unset, f.write = true, true
	case pv == "read-all" || pv == "{}" || pv == "none":
	case pv == "write-all":
		f.write = true
	default:
		for _, l := range lines(pv) {
			if _, lvl, ok := strings.Cut(l, ":"); !ok || strings.TrimSpace(lvl) != "read" && strings.TrimSpace(lvl) != "none" {
				f.write = true
			}
		}
	}
	u, _ := mode(a, nil, model.ModeCIUses)
	f.uses = lines(u.val)
	g, _ := mode(a, nil, model.ModeCIGuard)
	f.guard = strings.Contains(strings.ToLower(g.val), "author_association")
	return f
}

// guardInput reports whether a catalogued guard input of the job's agent
// action holds a user list (a recognised guard) and whether one holds an
// open value such as "*".
func (w *world) guardInputs(a *model.Agent, f ciFacts) (listed bool, open []string) {
	for _, use := range f.uses {
		act, ok := w.cat.AgentAction(use)
		if !ok {
			continue
		}
		for _, in := range act.GuardInputs {
			e, ok := mode(a, nil, model.ModeCIInputPrefix+in)
			if !ok || e.val == "" {
				continue
			}
			isOpen := false
			for _, ov := range act.OpenValues {
				for _, part := range strings.Split(e.val, ",") {
					if strings.TrimSpace(part) == ov {
						isOpen = true
					}
				}
			}
			if isOpen {
				open = append(open, in)
			} else {
				listed = true
			}
		}
	}
	return listed, open
}

// ciCaps: a CI agent reads the repository and the job's secrets, reads
// outside text when an untrusted event starts it, can comment where others
// read, and sends data out when its token may write or it holds secrets.
func (w *world) ciCaps(ca *ctxAnalysis) []cand {
	a := ca.a
	f := ciOf(a)
	ca.ciSemi = f.semi
	c := func(cl model.Class, r model.Reach, tool string) cand {
		return cand{class: cl, aut: model.Autonomous, reach: r, from: a.ID, tool: tool, evidence: a.Evidence}
	}
	read := "the repository checkout"
	if len(f.secrets) > 0 {
		read = "the repository checkout and the job's secrets"
	}
	cs := []cand{c(model.ReadPrivateData, model.ReachProject, read), c(model.WriteData, model.ReachAccount, "comments on the repository")}
	if len(f.untrusted) > 0 {
		cs = append(cs, c(model.IngestUntrusted, model.ReachInternet, "the "+strings.Join(f.untrusted, ", ")+" trigger"))
	}
	if f.write || len(f.secrets) > 0 {
		why := "a token that may write"
		if len(f.secrets) > 0 && !f.write {
			why = "the job's secrets"
		}
		cs = append(cs, c(model.CommunicateOut, model.ReachInternet, why))
	}
	return cs
}

func hex40(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
