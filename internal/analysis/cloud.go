package analysis

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// A cloud permission's rule text is cloud:<how>:<action>. No rule written for
// a coding tool's permission patterns can match it: the capabilities come from
// the catalogue alone, never through ca.autonomy or parseRule.
const cloudRulePrefix = "cloud:"

// isCloud reports whether a record comes from a cloud inventory. A workload
// that runs a known agent image keeps that agent's kind.
func isCloud(a *model.Agent) bool {
	if a == nil {
		return false
	}
	_, ok := a.Modes[model.ModeCloudProvider]
	return ok
}

// notToolRule reports whether a permission rule belongs to an importer and so
// is not a pattern for a coding tool.
func notToolRule(rule string) bool {
	return strings.HasPrefix(rule, cloudRulePrefix) || strings.HasPrefix(rule, saasRulePrefix)
}

func cloudProvider(a *model.Agent) string { return a.Modes[model.ModeCloudProvider].Raw() }

func cloudDisabled(a *model.Agent) bool {
	st, _ := mode(a, nil, model.ModeCloudState)
	return norm(st.val) == "disabled"
}

// parseCloudRule splits cloud:<how>:<action>. A grant that a workload gets
// from a cloud identity carries its provider in front of the action.
func parseCloudRule(rule, provider string) (how, prov, action string, ok bool) {
	rest, found := strings.CutPrefix(rule, cloudRulePrefix)
	if !found {
		return "", "", "", false
	}
	how, action, found = strings.Cut(rest, ":")
	if !found || action == "" || (how != "role" && how != "tool" && how != "workload-identity") {
		return "", "", "", false
	}
	prov = provider
	if how == "workload-identity" {
		if p, a, ok := strings.Cut(action, ":"); ok && a != "" {
			prov, action = p, a
		}
	}
	return how, prov, action, true
}

// cloudCaps derives the capabilities of a cloud agent from its permissions:
// one per class of each permission, from the permission. A permission with no
// catalogue entry, and a wildcard over a whole service, are unknown-tools; an
// entry with no class gives nothing.
func (w *world) cloudCaps(ca *ctxAnalysis) []cand {
	a := ca.a
	disabled := cloudDisabled(a)
	var cs []cand
	for _, p := range ca.perms {
		_, prov, action, ok := parseCloudRule(ruleText(p), cloudProvider(a))
		if !ok {
			continue
		}
		g := w.cat.CloudLookup(prov, action)
		classes := slices.Clone(g.Classes)
		if g.Unknown {
			classes = append(classes, model.UnknownTools)
		}
		aut := model.AutonomyUnknown
		switch {
		case disabled:
			aut = model.Deny
		case p.Decision == model.DecisionAsk:
			aut = model.Ask
		case p.Decision == model.DecisionAllow:
			aut = model.Autonomous
		}
		for _, cl := range classes {
			reach := model.ReachAccount
			if cl == model.UnknownTools {
				reach = model.ReachUnknown
			}
			cs = append(cs, cand{class: cl, aut: aut, reach: reach, from: p.ID, tool: action, evidence: p.Evidence})
		}
	}
	return cs
}

// cloudEnabled lists the cloud agents the cloud rules look at: a disabled
// agent is listed and never fires MS-083 to MS-085.
func (w *world) cloudEnabled() []*model.Agent {
	var out []*model.Agent
	for _, a := range w.agents {
		if isCloud(a) && !cloudDisabled(a) {
			out = append(out, a)
		}
	}
	return out
}

// adminWide reports whether a grant that the catalogue marks administrator
// reaches everything it can. A wildcard action on one resource is not
// administrator access in AWS; roles of the other clouds and of Kubernetes
// carry their reach with them.
func adminWide(provider, pattern string) bool {
	if provider == "aws" {
		return pattern == "*"
	}
	return true
}

// secretsWide reports whether a grant that reads secrets reaches a whole
// account, subscription, vault, project, cluster or namespace, and not one
// named secret.
func secretsWide(provider, pattern string) bool {
	p := strings.ToLower(pattern)
	switch provider {
	case "aws":
		return p == "*" || strings.HasSuffix(p, ":secret:*") || strings.HasSuffix(p, ":parameter/*") || strings.HasSuffix(p, ":parameter*")
	case "azure":
		return !strings.Contains(p, "/secrets/")
	case "kubernetes":
		return !strings.Contains(p, "#")
	}
	return true
}

// cloudRules raises MS-083, MS-084 and MS-085. MS-100 comes with the owners.
func (w *world) cloudRules() {
	for _, a := range w.cloudEnabled() {
		var admin, secrets []string
		var adminEv, secretEv []model.Evidence
		for _, c := range w.ctxOf[a.ID] {
			for _, p := range w.perms {
				if p.Context != c.ID || (p.Decision != model.DecisionAllow && p.Decision != model.DecisionAsk) {
					continue
				}
				how, prov, action, ok := parseCloudRule(ruleText(p), cloudProvider(a))
				if !ok {
					continue
				}
				pattern := p.ToolPattern.Raw()
				g := w.cat.CloudLookup(prov, action)
				if (g.Admin && adminWide(prov, pattern)) || (action == "*" && pattern == "*") {
					admin = append(admin, describeGrant(how, action, pattern))
					adminEv = append(adminEv, p.Evidence...)
				}
				if g.Secrets && secretsWide(prov, pattern) {
					secrets = append(secrets, describeGrant(how, action, pattern))
					secretEv = append(secretEv, p.Evidence...)
				}
			}
		}
		if len(admin) > 0 {
			slices.Sort(admin)
			w.emit("MS-083", a.ID, model.High, "", "holds administrator permissions: "+listNames(slices.Compact(admin)), adminEv)
		}
		if len(secrets) > 0 {
			slices.Sort(secrets)
			w.emit("MS-085", a.ID, model.High, "", "can read every secret in its scope: "+listNames(slices.Compact(secrets)), secretEv)
		}
		if auth, _ := mode(a, nil, model.ModeCloudEndpointAuth); norm(auth.val) == "none" {
			w.emit("MS-084", a.ID, model.High, "", "has an endpoint that accepts unauthenticated callers", a.Evidence)
		}
	}
}

func describeGrant(how, action, pattern string) string {
	s := action
	if pattern != "" && pattern != "*" {
		s += " on " + pattern
	}
	if how == "tool" {
		s += " (through a tool's identity)"
	}
	return s
}

// guid reports whether s is a GUID, which names a thing and not a person.
func guid(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if r != '-' {
				return false
			}
		case !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F'):
			return false
		}
	}
	return true
}

// cloudPerson reports whether a value from a tag or an audit event could be a
// person: not a shared or service account, an ARN or a GUID.
func cloudPerson(v string) bool {
	l := strings.ToLower(strings.TrimSpace(v))
	if !personLike(l) || guid(l) {
		return false
	}
	_, domain, _ := strings.Cut(l, "@")
	return !strings.HasSuffix(domain, "gserviceaccount.com") && !strings.HasSuffix(domain, ".svc.id.goog") &&
		!strings.HasSuffix(domain, "amazonaws.com")
}

// declaredPerson is stricter than cloudPerson: a tag or label value is read as
// a person only when it is an e-mail address, since a plain word is as likely a
// team name.
func declaredPerson(v string) bool {
	local, domain, ok := strings.Cut(strings.TrimSpace(v), "@")
	return ok && local != "" && strings.Contains(domain, ".") && cloudPerson(v)
}

// cloudOwner sets the owner of a cloud agent from what the inventory says: a
// declared owner, then a row of owners.csv, then the person who created it.
// It reports whether one was found; the linked repository's author comes next.
func (w *world) cloudOwner(a *model.Agent) bool {
	declared, _ := mode(a, nil, model.ModeCloudOwner)
	for _, v := range strings.Split(declared.val, "\n") {
		if declaredPerson(v) {
			if o, ok := w.byAccount(v); ok {
				w.setOwner(a, o, model.OwnerCloudDeclared)
				return true
			}
		}
	}
	prov, _ := mode(a, nil, model.ModeCloudProvider)
	acct, _ := mode(a, nil, model.ModeCloudAccount)
	res, _ := mode(a, nil, model.ModeCloudResource)
	key := cloudRulePrefix + prov.val + ":" + acct.val + ":" + res.val
	for _, e := range w.in.Owners {
		if strings.EqualFold(strings.TrimSpace(e.Account), key) && !e.Shared && e.Principal.Raw() != "" && personLike(e.Principal.Raw()) {
			w.setOwner(a, w.owner(strings.ToLower(e.Principal.Raw()), e.Name, e.Team), model.OwnerFileOwner)
			return true
		}
	}
	creator, _ := mode(a, nil, model.ModeCloudCreator)
	if cloudPerson(creator.val) {
		if o, ok := w.byAccount(creator.val); ok {
			w.setOwner(a, o, model.OwnerCloudCreator)
			return true
		}
	}
	return false
}

// cloudOwnerNote says why a declared owner did not count.
func cloudOwnerNote(a *model.Agent) string {
	declared, _ := mode(a, nil, model.ModeCloudOwner)
	var names []string
	for _, v := range strings.Split(declared.val, "\n") {
		if v = strings.TrimSpace(v); v != "" && !declaredPerson(v) {
			names = append(names, v)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return " (declared owner " + listNames(names) + " is not a person)"
}
