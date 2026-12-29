package census

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// LowCodeScope is the host-kind ID the import of one low-code platform
// account is filed under. It names no machine: a workflow agent has no host.
func LowCodeScope(tenant, platform, account string) model.ID {
	return model.HostID(tenant, "lowcode:"+platform+":"+account)
}

func validLowCodePlatform(p string) bool {
	return slices.Contains([]string{"n8n", "zapier", "agentforce"}, p)
}

// lowcodeModeKeys are the only settings an import gives an agent.
var lowcodeModeKeys = []string{model.ModeLowcodeID, model.ModeLowcodeAccount, model.ModeLowcodeState, model.ModeLowcodeWhy, model.ModeLowcodeTrigger,
	model.ModeLowcodeExposure, model.ModeLowcodeStarts, model.ModeLowcodeRunAs, model.ModeLowcodeRunAsUser, model.ModeLowcodeAudience,
	model.ModeLowcodeSandbox, model.ModeLowcodeCalls, model.ModeLowcodeUnmapped, model.ModeLowcodeDynamic, model.ModeLowcodeTopics,
	model.ModeLowcodeOwnerState, model.ModeLowcodeOwnerDetail, model.ModeLowcodeCarried}

// lowcodeLocal checks one record of a low-code import against its account. The
// scope may give sources, workflow agents and their contexts, permissions,
// credentials and MCP servers, and owners: nothing that belongs to a host.
func lowcodeLocal(tenant, lowcode string, r model.Record) (proven bool, reason string) {
	platform, account, _ := strings.Cut(lowcode, ":")
	switch x := r.(type) {
	case *model.Source, *model.Owner:
		return false, ""
	case *model.Agent:
		id, ok := x.Modes[model.ModeLowcodeID]
		if x.Host != "" || x.OSUser.Raw() != "" {
			return false, refHost
		}
		if !ok || x.AgentKind != model.WorkflowAgent || x.Tool != platform || x.Modes[model.ModeLowcodeAccount].Raw() != account ||
			x.ID != model.AgentID(tenant, "", x.Tool, "", account+":"+id.Raw()) {
			return false, refID
		}
		for k := range x.Modes {
			if !slices.Contains(lowcodeModeKeys, k) {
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
		if !strings.HasPrefix(x.Rule.Raw(), "lowcode:") || (x.Decision != model.DecisionAllow && x.Decision != model.DecisionAsk) ||
			x.ID != model.PermissionID(tenant, x.Context, string(x.Scope), x.Decision, x.Rule.Raw()) {
			return false, refID
		}
		return true, ""
	case *model.Credential:
		if x.Agent == "" || (x.Place != model.PlaceReference && x.Place != model.PlaceConfigLiteral) {
			return false, refID
		}
		return false, ""
	case *model.McpServer:
		if x.Transport == model.TransportStdio {
			return false, refID
		}
		return false, ""
	}
	return false, refHost
}
