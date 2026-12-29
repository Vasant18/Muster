package saas

import (
	"fmt"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// copilotKey is the stable ID of an agent: its environment and its inventory ID.
func copilotKey(env, name string) string { return env + "/" + name }

// connectorResource makes a connector ID fit the permission rule text, which
// separates its parts with colons.
func connectorResource(id string) string { return strings.ReplaceAll(id, ":", "%3A") }

func (m *mapper) copilot() {
	r := m.imp.Rows
	short := 0
	for _, c := range r.CopilotAgents {
		m.note(c.Where, "agent")
		if c.Name == "" {
			continue
		}
		a := m.getFor(toolCopilot, copilotKey(strings.ToLower(c.EnvironmentID), c.Name))
		a.identity = true
		a.at(c.File, c.Line)
		if a.name == "" || c.DisplayName != "" && c.DisplayName < a.name {
			a.name = c.DisplayName
		}
		a.enabled = mergeEnabled(a.enabled, Unknown)
		if c.SharedWithTenant == Yes {
			a.reach = "tenant"
		}
		a.quarantined = a.quarantined || c.Quarantined == Yes
		if c.OwnerID != "" {
			a.owners = append(a.owners, ownerRef{id: c.OwnerID, role: "owner"})
		}
		if c.CreatedBy != "" {
			a.owners = append(a.owners, ownerRef{id: c.CreatedBy, role: "maker"})
		}
		if link := m.apps[strings.ToLower(c.EntraAgentID)]; c.EntraAgentID != "" && link != nil && link.tool == "entra" {
			a.linked = c.EntraAgentID
			for _, o := range link.owners {
				a.owners = append(a.owners, o)
			}
		}
		add := func(how, resource, name string, ask bool) {
			a.perms = append(a.perms, perm{how: how, resource: resource, name: name, scope: model.ScopeUser, reach: "users", file: c.File, line: c.Line, ask: ask})
		}
		if c.Connectors == nil {
			add("delegated", "", "unknown", false) // the export does not say what the agent can do
		}
		listed := 0
		for _, op := range c.Connectors {
			name := op.OperationID
			if name == "" {
				name = "unlisted"
			} else {
				listed++ // the inventory counts disabled operations too
			}
			if op.Enabled == No {
				continue
			}
			if op.ConnectionProvider == "user" {
				add("delegated", connectorResource(op.ConnectorID), name, op.Consent == Yes)
			} else {
				add("application", connectorResource(op.ConnectorID), name, false) // a maker's connection runs for every user
			}
		}
		if c.ConnectorsTotal != nil && c.Connectors != nil && *c.ConnectorsTotal > listed {
			add("delegated", "", "unknown", false)
			short++
			m.capListed += listed
			m.capCounted += *c.ConnectorsTotal
		}
		if c.WebSearch == Yes {
			add("application", "copilot-studio", "web-search", false)
		}
	}
	m.capShort = short
	if short > 0 {
		m.info = append(m.info, fmt.Sprintf("%d Copilot Studio agents list fewer connector operations than the inventory counts for them (%d listed, %d counted); the inventory lists at most 200 resources of each type, and the rest are unknown",
			short, m.capListed, m.capCounted))
	}
}
