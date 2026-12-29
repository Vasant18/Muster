package census

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// SaaSScope is the host-kind ID the import of one vendor account is filed
// under. It names no machine: a SaaS agent has no host.
func SaaSScope(tenant, vendor, account string) model.ID {
	return model.HostID(tenant, "saas:"+vendor+":"+account)
}

// saasTools are the tools a vendor's import may give an agent.
var saasTools = map[string][]string{"microsoft": {"entra", "copilot-studio"}, "google": {"google-workspace"}, "slack": {"slack"},
	"github": {"github-app"}, "okta": {"okta"}}

// saasModeKeys are the only settings an import gives an agent.
var saasModeKeys = []string{model.ModeSaaSAppID, model.ModeSaaSState, model.ModeSaaSReach, model.ModeSaaSBroad, model.ModeSaaSWhy,
	model.ModeSaaSOwnerState, model.ModeSaaSGranting, model.ModeSaaSCarried, model.ModeSaaSPublisher, model.ModeSaaSInherited,
	model.ModeSaaSOwnerDetail, model.ModeSaaSLinked, model.ModeSaaSQuarantined}

// saasLocal checks one record of a SaaS import against its account. The scope
// may give sources, SaaS agents and their contexts and permissions, and
// owners: nothing that belongs to a host.
func saasLocal(tenant, saas string, r model.Record) (proven bool, reason string) {
	vendor, account, _ := strings.Cut(saas, ":")
	switch x := r.(type) {
	case *model.Source, *model.Owner:
		return false, ""
	case *model.Agent:
		app, ok := x.Modes[model.ModeSaaSAppID]
		if x.Host != "" || x.OSUser.Raw() != "" {
			return false, refHost
		}
		if !ok || x.AgentKind != model.SaaSAgent || !slices.Contains(saasTools[vendor], x.Tool) ||
			x.ID != model.AgentID(tenant, "", x.Tool, "", account+":"+strings.ToLower(app.Raw())) {
			return false, refID
		}
		for k := range x.Modes {
			if !slices.Contains(saasModeKeys, k) {
				return false, refID
			}
		}
		return true, ""
	case *model.Context:
		if !x.Project.IsZero() || x.ID != model.ContextID(tenant, x.Agent, "") {
			return false, refID
		}
		return true, ""
	case *model.Permission:
		if !strings.HasPrefix(x.Rule.Raw(), "saas:") || (x.Decision != model.DecisionAllow && x.Decision != model.DecisionAsk) ||
			x.ID != model.PermissionID(tenant, x.Context, string(x.Scope), x.Decision, x.Rule.Raw()) {
			return false, refID
		}
		return true, ""
	}
	return false, refHost
}
