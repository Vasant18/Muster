package analysis

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// A SaaS permission's rule text is saas:<how>:<resource>:<name>. No rule
// written for a coding tool's permission patterns can match it: the SaaS
// capabilities are derived from the catalogue alone, never through
// ca.autonomy or parseRule.
const saasRulePrefix = "saas:"

func isSaaS(a *model.Agent) bool { return a != nil && a.AgentKind == model.SaaSAgent }

// saasVendor names the vendor whose catalogue entries an agent's tool reads.
func saasVendor(tool string) string {
	switch tool {
	case "google-workspace":
		return "google"
	case "slack":
		return "slack"
	case "github-app":
		return "github"
	case "okta":
		return "okta"
	}
	return "microsoft" // entra and copilot-studio
}

func parseSaaSRule(rule string) (how, resource, name string, ok bool) {
	rest, found := strings.CutPrefix(rule, saasRulePrefix)
	if !found {
		return "", "", "", false
	}
	parts := strings.SplitN(rest, ":", 3)
	if len(parts) != 3 || (parts[0] != "application" && parts[0] != "delegated") {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

// saasCaps derives the capabilities of a SaaS agent from its permissions: one
// per class of each permission, from the permission. A permission with no
// catalogue entry is unknown-tools.
func (w *world) saasCaps(ca *ctxAnalysis) []cand {
	a := ca.a
	state, _ := mode(a, ca.c, model.ModeSaaSState)
	disabled := norm(state.val) == "disabled"
	vendor := saasVendor(a.Tool)
	var cs []cand
	for _, p := range ca.perms {
		how, resource, name, ok := parseSaaSRule(ruleText(p))
		if !ok {
			continue
		}
		g := w.cat.SaaSLookup(vendor, resource, name, how)
		classes := g.Classes
		if !g.Known || len(classes) == 0 {
			classes = []model.Class{model.UnknownTools}
		}
		aut := model.AutonomyUnknown
		switch {
		case disabled:
			aut = model.Deny
		case p.Decision == model.DecisionAsk:
			aut = model.Ask
		case how == "application":
			aut = model.Autonomous
		}
		for _, cl := range classes {
			cs = append(cs, cand{class: cl, aut: aut, reach: model.ReachAccount, from: p.ID, tool: name, evidence: p.Evidence})
		}
	}
	return cs
}

// saasEnabled lists the SaaS agents the rules look at: a disabled, suspended
// or inactive app is listed but never fires MS-080 to MS-082.
func (w *world) saasEnabled() []*model.Agent {
	var out []*model.Agent
	for _, a := range w.agents {
		if !isSaaS(a) {
			continue
		}
		if st, _ := mode(a, nil, model.ModeSaaSState); norm(st.val) == "disabled" {
			continue
		}
		out = append(out, a)
	}
	return out
}

// saasRules raises MS-080 and MS-082. MS-081 comes with the owners.
func (w *world) saasRules() {
	for _, a := range w.saasEnabled() {
		var broad []string
		var ev []model.Evidence
		vendor := saasVendor(a.Tool)
		for _, c := range w.ctxOf[a.ID] {
			for _, p := range w.perms {
				if p.Context != c.ID || (p.Decision != model.DecisionAllow && p.Decision != model.DecisionAsk) {
					continue
				}
				how, resource, name, ok := parseSaaSRule(ruleText(p))
				if ok && w.cat.SaaSLookup(vendor, resource, name, how).Broad {
					broad = append(broad, name)
					ev = append(ev, p.Evidence...)
				}
			}
		}
		if len(broad) > 0 {
			slices.Sort(broad)
			broad = slices.Compact(broad)
			w.emit("MS-080", a.ID, model.High, "", "holds broad permissions: "+listNames(broad), ev)
		}
		if reach, _ := mode(a, nil, model.ModeSaaSReach); norm(reach.val) == "tenant" {
			w.emit("MS-082", a.ID, model.High, "", "has access that the whole account granted: consent for all users or an application permission", a.Evidence)
		}
	}
}

func listNames(names []string) string {
	const max = 5
	if len(names) <= max {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:max], ", "), len(names)-max)
}

// saasOwner finishes the ownership of a SaaS agent: an owners.csv row whose
// account is saas:<vendor>:<app ID>, then MS-081 when no accountable person
// remains. MS-081 takes the place of MS-100 for these agents.
func (w *world) saasOwner(a *model.Agent) {
	if a.Owner == "" {
		app, _ := mode(a, nil, model.ModeSaaSAppID)
		key := saasRulePrefix + saasVendor(a.Tool) + ":" + app.val
		for _, e := range w.in.Owners {
			if strings.EqualFold(strings.TrimSpace(e.Account), key) && !e.Shared && e.Principal.Raw() != "" && personLike(e.Principal.Raw()) {
				w.setOwner(a, w.owner(strings.ToLower(e.Principal.Raw()), e.Name, e.Team), model.OwnerFileOwner)
				return
			}
		}
	}
	if a.Owner != "" {
		return
	}
	for _, e := range w.saasEnabled() {
		if e != a {
			continue
		}
		why := "no owner or sponsor is declared"
		if st, _ := mode(a, nil, model.ModeSaaSOwnerState); st.val == "disabled" || st.val == "departed" {
			why = "every declared owner is disabled, gone or not a person"
		}
		if d, ok := mode(a, nil, model.ModeSaaSOwnerDetail); ok && d.val != "" {
			why += " (" + d.val + ")"
		}
		w.emit("MS-081", a.ID, model.High, "", "has no accountable owner: "+why, a.Evidence)
	}
}
