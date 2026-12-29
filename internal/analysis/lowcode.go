package analysis

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// A low-code permission's rule text is lowcode:<how>:<type>[:<operation>]. No
// rule written for a coding tool's permission patterns can match it: the
// capabilities are derived from the catalogue alone, never through
// ca.autonomy or parseRule.
const lowcodeRulePrefix = "lowcode:"

func isLowCode(a *model.Agent) bool { return a != nil && a.AgentKind == model.WorkflowAgent }

// parseLowCodeRule splits a permission's rule text. For identity, everything
// after the how is the name.
func parseLowCodeRule(rule string) (how, typ, op string, ok bool) {
	rest, found := strings.CutPrefix(rule, lowcodeRulePrefix)
	if !found {
		return "", "", "", false
	}
	how, rest, found = strings.Cut(rest, ":")
	if !found || rest == "" || !slices.Contains([]string{"tool", "step", "identity", "action"}, how) {
		return "", "", "", false
	}
	if how == "identity" {
		return how, rest, "", true
	}
	typ, op, _ = strings.Cut(rest, ":")
	un := strings.NewReplacer("%3A", ":", "%25", "%")
	return how, un.Replace(typ), un.Replace(op), true
}

func lowcodeDisabled(a *model.Agent) bool {
	st, _ := mode(a, nil, model.ModeLowcodeState)
	return norm(st.val) == "disabled"
}

// lowcodeCaps derives the capabilities of a low-code agent from its
// permissions. A type with no catalogue entry is unknown-tools.
func (w *world) lowcodeCaps(ca *ctxAnalysis) []cand {
	a := ca.a
	disabled := lowcodeDisabled(a)
	starts, _ := mode(a, ca.c, model.ModeLowcodeStarts)
	var cs []cand
	for _, p := range ca.perms {
		how, typ, op, ok := parseLowCodeRule(ruleText(p))
		if !ok {
			continue
		}
		var classes []model.Class
		if how == "identity" {
			classes = w.lowcodeIdentityClasses(a.Tool, typ)
		} else {
			g := w.cat.LowCodeLookup(a.Tool, typ, op)
			classes = slices.Clone(g.Classes)
			if !g.Known || g.UnknownTools {
				classes = append(classes, model.UnknownTools)
			}
		}
		aut := model.AutonomyUnknown
		switch {
		case disabled:
			aut = model.Deny
		case p.Decision == model.DecisionAsk:
			aut = model.Ask
		case how == "tool" || how == "action" || how == "identity":
			aut = model.Autonomous
		case norm(starts.val) == "unattended":
			aut = model.Autonomous
		}
		for _, cl := range classes {
			cs = append(cs, cand{class: cl, aut: aut, reach: defaultReach(cl), from: p.ID, tool: typ, evidence: p.Evidence})
		}
	}
	return cs
}

// lowcodeIdentityClasses is what holding an identity permission lets an agent
// do. On n8n and Zapier the permission exists only for a node that the
// catalogue marks as administering.
func (w *world) lowcodeIdentityClasses(platform, name string) []model.Class {
	if platform != "agentforce" {
		return nil
	}
	sp, ok := w.cat.LowCodeSystemPermission(name)
	if !ok || name == unresolvedGroup {
		return []model.Class{model.UnknownTools}
	}
	return slices.Clone(sp.Classes)
}

// unresolvedGroup names the identity permission of a permission set group
// whose own permissions are not in the export.
const unresolvedGroup = "(unresolved-permission-set-group)"

// lowcodeEnabled lists the low-code agents the rules look at: a disabled
// workflow is listed but never fires MS-086 to MS-089.
func (w *world) lowcodeEnabled() []*model.Agent {
	var out []*model.Agent
	for _, a := range w.agents {
		if isLowCode(a) && !lowcodeDisabled(a) {
			out = append(out, a)
		}
	}
	return out
}

// lowcodePerms lists the allow and ask permissions of an agent, with the parts
// of the rule text.
type lowcodePerm struct {
	p            *model.Permission
	how, typ, op string
}

func (w *world) lowcodePerms(a *model.Agent) []lowcodePerm {
	var out []lowcodePerm
	for _, c := range w.ctxOf[a.ID] {
		for _, p := range w.perms {
			if p.Context != c.ID || (p.Decision != model.DecisionAllow && p.Decision != model.DecisionAsk) {
				continue
			}
			if how, typ, op, ok := parseLowCodeRule(ruleText(p)); ok {
				out = append(out, lowcodePerm{p, how, typ, op})
			}
		}
	}
	return out
}

// lowcodeRules raises MS-086, MS-087 and MS-088. MS-089 comes with the owners.
func (w *world) lowcodeRules() {
	for _, a := range w.lowcodeEnabled() {
		perms := w.lowcodePerms(a)
		w.lowcodeExposed(a, perms)
		w.lowcodeCodeTool(a, perms)
		w.lowcodePrivileged(a, perms)
	}
}

// MS-086: anyone can start the agent and it can act.
func (w *world) lowcodeExposed(a *model.Agent, perms []lowcodePerm) {
	exp, _ := mode(a, nil, model.ModeLowcodeExposure)
	sev := model.Medium
	switch norm(exp.val) {
	case "anonymous":
		sev = model.High
	case "url-secret":
	default:
		return
	}
	var acts []string
	var ev []model.Evidence
	for _, cr := range w.creds {
		if cr.Agent == a.ID && cr.Place == model.PlaceReference {
			acts = append(acts, "a credential reference")
			ev = append(ev, cr.Evidence...)
			break
		}
	}
	for _, lp := range perms {
		if lp.how == "identity" {
			continue
		}
		g := w.cat.LowCodeLookup(a.Tool, lp.typ, lp.op)
		acting := !g.Known || g.UnknownTools
		for _, cl := range g.Classes {
			switch cl {
			case model.CommunicateOut, model.WriteData, model.ExecuteCode, model.ManageIdentity, model.UnknownTools:
				acting = true
			}
		}
		if acting {
			acts = append(acts, lp.typ)
			ev = append(ev, lp.p.Evidence...)
		}
	}
	if len(acts) == 0 {
		return
	}
	slices.Sort(acts)
	acts = slices.Compact(acts)
	way := "anyone with the address can start it"
	if sev == model.High {
		way = "anyone can start it, without authentication"
	}
	w.emit("MS-086", a.ID, sev, "", way+", and it can act: "+listNames(acts), append(ev, modeEvidence(a, model.ModeLowcodeExposure)...))
}

// MS-087: the model can choose to run code.
func (w *world) lowcodeCodeTool(a *model.Agent, perms []lowcodePerm) {
	var names []string
	var ev []model.Evidence
	for _, lp := range perms {
		if lp.how != "tool" || lp.p.Decision == model.DecisionAsk {
			continue
		}
		if slices.Contains(w.cat.LowCodeLookup(a.Tool, lp.typ, lp.op).Classes, model.ExecuteCode) {
			names = append(names, lp.typ)
			ev = append(ev, lp.p.Evidence...)
		}
	}
	if len(names) == 0 {
		return
	}
	slices.Sort(names)
	names = slices.Compact(names)
	w.emit("MS-087", a.ID, model.High, "", "the model can choose to run code without asking: "+listNames(names), ev)
}

// MS-088: the agent runs as a highly privileged identity.
func (w *world) lowcodePrivileged(a *model.Agent, perms []lowcodePerm) {
	var names []string
	var ev []model.Evidence
	for _, lp := range perms {
		admin := false
		switch lp.how {
		case "identity":
			if a.Tool == "agentforce" {
				sp, ok := w.cat.LowCodeSystemPermission(lp.typ)
				admin = ok && sp.Admin
			} else {
				admin = true
			}
		case "action":
			admin = w.cat.LowCodeLookup(a.Tool, lp.typ, lp.op).Admin
		}
		if admin {
			names = append(names, lp.typ)
			ev = append(ev, lp.p.Evidence...)
		}
	}
	if len(names) == 0 {
		return
	}
	slices.Sort(names)
	names = slices.Compact(names)
	w.emit("MS-088", a.ID, model.High, "", "runs as a highly privileged identity: "+listNames(names), ev)
}

// lowcodeOwner finishes the ownership of a low-code agent: an owners.csv row
// whose account is lowcode:<platform>:<account>:<ID>, then MS-089 when no
// accountable person remains. MS-089 takes the place of MS-100 for these agents.
func (w *world) lowcodeOwner(a *model.Agent) {
	if a.Owner == "" {
		acct, _ := mode(a, nil, model.ModeLowcodeAccount)
		id, _ := mode(a, nil, model.ModeLowcodeID)
		key := lowcodeRulePrefix + a.Tool + ":" + acct.val + ":" + id.val
		for _, e := range w.in.Owners {
			if strings.EqualFold(strings.TrimSpace(e.Account), key) && !e.Shared && e.Principal.Raw() != "" && personLike(e.Principal.Raw()) {
				w.setOwner(a, w.owner(strings.ToLower(e.Principal.Raw()), e.Name, e.Team), model.OwnerFileOwner)
				return
			}
		}
	}
	if a.Owner != "" || lowcodeDisabled(a) {
		return
	}
	why := "no owner is declared"
	if st, _ := mode(a, nil, model.ModeLowcodeOwnerState); st.val == "disabled" || st.val == "departed" {
		why = "every declared owner is disabled, gone or not a person"
	}
	if d, ok := mode(a, nil, model.ModeLowcodeOwnerDetail); ok && d.val != "" {
		why += " (" + d.val + ")"
	}
	w.emit("MS-089", a.ID, model.High, "", "has no accountable owner: "+why, a.Evidence)
}
