package saas

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

func (m *mapper) okta() {
	m.users(OktaUsers)
	r := m.imp.Rows
	appsGiven := len(r.OktaApps) > 0
	byClient := map[string]string{} // client ID -> app ID
	byORN := map[string]string{}
	clientCreds := map[string]bool{}
	listed := map[string]bool{}
	for _, row := range r.OktaApps {
		m.note(row.Where, "app")
		if row.ID == "" {
			continue
		}
		a := m.get(row.ID)
		listed[a.id] = true
		a.at(row.File, row.Line)
		if a.name == "" || row.Label != "" && row.Label < a.name {
			a.name = row.Label
		}
		a.enabled = mergeEnabled(a.enabled, oktaState(row.Status))
		if row.ClientID != "" {
			byClient[strings.ToLower(row.ClientID)] = a.id
		}
		if row.ORN != "" {
			byORN[strings.ToLower(row.ORN)] = a.id
		}
		if slices.ContainsFunc(row.GrantTypes, func(g string) bool { return strings.EqualFold(g, "client_credentials") }) {
			clientCreds[a.id] = true
		}
	}
	resolve := func(client string) string {
		low := strings.ToLower(client)
		if id, ok := byClient[low]; ok {
			return id
		}
		return low
	}
	for _, row := range r.OktaAIAgents {
		m.note(row.Where, "agent")
		key := strings.ToLower(row.AppInstanceID)
		switch {
		case key != "":
		case row.ClientID != "":
			key = resolve(row.ClientID)
		case row.ID != "":
			key = "agent:" + strings.ToLower(row.ID)
		default:
			continue
		}
		a := m.get(key)
		a.identity = true
		a.at(row.File, row.Line)
		if a.name == "" || row.Name != "" && row.Name < a.name {
			a.name = row.Name
		}
		a.enabled = mergeEnabled(a.enabled, oktaAgentState(row.Status))
	}
	for _, g := range r.OktaGrants {
		m.note(g.Where, "grant")
		if g.AppID == "" || !strings.EqualFold(g.Status, "ACTIVE") {
			continue // only an active grant gives a permission
		}
		a := m.get(resolve(g.AppID))
		a.at(g.File, g.Line)
		p := perm{how: "delegated", name: g.ScopeID, scope: model.ScopeUser, reach: "users", file: g.File, line: g.Line}
		if clientCreds[a.id] {
			p.how = "application"
		}
		switch strings.ToUpper(g.Source) {
		case "END_USER":
			if g.UserID != "" {
				p.principal = g.UserID
				a.granters[m.canon(g.UserID)] = true
			}
		default: // ADMIN, or a source that says neither: the riskier reading
			p.scope, p.reach = model.ScopeManaged, "tenant"
		}
		a.perms = append(a.perms, p)
	}
	for _, id := range m.ids() {
		m.apps[id].notInExp = appsGiven && !listed[id] && !m.apps[id].identity
	}
	m.logins, m.groups = map[string]string{}, map[string]bool{}
	for _, o := range r.OktaOwners {
		m.note(o.Where, "owner")
		id, ok := byORN[strings.ToLower(o.App)]
		if !ok || o.PrincipalID == "" {
			continue
		}
		a := m.apps[id]
		if o.Email != "" {
			m.logins[strings.ToLower(o.PrincipalID)] = o.Email
		}
		if o.PrincipalType != "user" && o.PrincipalType != "users" {
			m.groups[strings.ToLower(o.PrincipalID)] = true // a group, or a principal that says otherwise, is not a person
		}
		a.owners = append(a.owners, ownerRef{id: o.PrincipalID, role: "owner"})
	}
	for _, u := range r.Users {
		m.note(u.Where, "user")
	}
}

func oktaState(status string) Tristate {
	switch strings.ToUpper(status) {
	case "ACTIVE":
		return Yes
	case "INACTIVE", "DELETED":
		return No
	}
	return Unknown
}

func oktaAgentState(status string) Tristate {
	switch strings.ToUpper(status) {
	case "ACTIVE":
		return Yes
	case "INACTIVE":
		return No
	}
	return Unknown
}
