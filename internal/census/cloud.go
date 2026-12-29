package census

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// CloudScope is the host-kind ID the import of one cloud account is filed
// under. It names no machine: a cloud agent has no host.
func CloudScope(tenant, provider, account string) model.ID {
	return model.HostID(tenant, "cloud:"+provider+":"+account)
}

// CloudProviders are the providers an import may name.
var CloudProviders = []string{"aws", "azure", "gcp", "kubernetes"}

// CloudRef names the account of a cloud import and the places it covers.
type CloudRef struct {
	Provider  string   `json:"provider"`
	Account   string   `json:"account"`
	Locations []string `json:"locations,omitempty"`
}

// cloudModeKeys are the only settings an import gives an agent, besides the
// gateway keys of a workload that runs a known assistant.
var cloudModeKeys = []string{model.ModeCloudProvider, model.ModeCloudAccount, model.ModeCloudResource, model.ModeCloudState,
	model.ModeCloudLocation, model.ModeCloudIdentity, model.ModeCloudToken, model.ModeCloudExposure, model.ModeCloudEndpointAuth,
	model.ModeCloudSecrets, model.ModeCloudShared, model.ModeCloudConditions, model.ModeCloudUnmapped, model.ModeCloudWhy,
	model.ModeCloudRepo, model.ModeCloudOwner, model.ModeCloudCreator, model.ModeCloudCarried, model.ModeCloudLinked,
	model.ModeGatewayBind, model.ModeGatewayAuth}

// cloudLocal checks one record of a cloud import against its account. The
// scope may give sources, cloud agents with their contexts, permissions and
// credentials, and the remote MCP servers they point at: nothing that belongs
// to a host, and no agent of another account.
func cloudLocal(tenant string, ref CloudRef, r model.Record) (proven bool, reason string) {
	switch x := r.(type) {
	case *model.Source:
		return false, ""
	case *model.Agent:
		if x.Host != "" || x.OSUser.Raw() != "" || x.AgentKind == model.CIAgent || x.AgentKind == model.SaaSAgent {
			return false, refHost
		}
		res := x.Modes[model.ModeCloudResource]
		if x.Modes[model.ModeCloudProvider].Raw() != ref.Provider || x.Modes[model.ModeCloudAccount].Raw() != ref.Account ||
			x.ID != model.AgentID(tenant, "", x.Tool, "", ref.Account+":"+res.Raw()) {
			return false, refID
		}
		for k := range x.Modes {
			if !slices.Contains(cloudModeKeys, k) {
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
		if !strings.HasPrefix(x.Rule.Raw(), "cloud:") || x.Scope != model.ScopeManaged || (x.Decision != model.DecisionAllow && x.Decision != model.DecisionAsk) ||
			x.ID != model.PermissionID(tenant, x.Context, string(x.Scope)+":"+x.ToolPattern.Raw(), x.Decision, x.Rule.Raw()) {
			return false, refID
		}
		return true, ""
	case *model.Credential:
		if x.Place != model.PlaceEnvLiteral || x.ID != model.CredentialID(tenant, x.Agent, x.Place, "", x.KeyName.Raw()) {
			return false, refID
		}
		return true, ""
	case *model.McpServer:
		if !x.Transport.Remote() {
			return false, refID
		}
		return false, ""
	}
	return false, refHost
}
