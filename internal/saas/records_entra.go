package saas

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// Directories of Microsoft's own first-party apps.
// https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/governance/verify-first-party-apps-sign-in
var microsoftDirectories = []string{"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"}

func (m *mapper) get(id string) *app { return m.getFor(Tool(m.imp.Vendor), id) }

func (m *mapper) getFor(tool, id string) *app {
	id = strings.ToLower(id)
	a := m.apps[id]
	if a == nil {
		a = &app{id: id, tool: tool, file: 1 << 20, granters: map[string]bool{}}
		m.apps[id] = a
	}
	return a
}

func (a *app) at(file, line int) {
	if file < a.file || file == a.file && line < a.line {
		a.file, a.line = file, line
	}
}

func (m *mapper) entra() {
	m.users(EntraUsers)
	r := m.imp.Rows
	spGiven := false
	for _, in := range m.imp.Files {
		if in.Kind == EntraServicePrincipals {
			spGiven = true
		}
	}
	objToApp := map[string]string{}
	listed := map[string]bool{}
	roles := map[string]map[string]string{}
	appsByAppID := map[string][]string{}
	for _, row := range r.Apps {
		m.note(row.Where, "service principal")
		if row.ObjectID == "" {
			continue
		}
		a := m.get(row.ObjectID)
		listed[a.id] = true
		a.enabled = mergeEnabled(a.enabled, row.Enabled)
		if a.name == "" || row.Name != "" && row.Name < a.name {
			a.name = row.Name
		}
		a.at(row.File, row.Line)
		if slices.Contains(microsoftDirectories, strings.ToLower(row.PublisherTenant)) {
			a.publish = "microsoft"
		}
		appID := strings.ToLower(row.AppID)
		objToApp[a.id] = appID
		if appID != "" && !slices.Contains(appsByAppID[appID], a.id) {
			appsByAppID[appID] = append(appsByAppID[appID], a.id)
		}
		if roles[a.id] == nil {
			roles[a.id] = map[string]string{}
		}
		for _, ar := range row.AppRoles {
			roles[a.id][strings.ToLower(ar.ID)] = ar.Value
		}
	}
	resolve := func(resourceID string) string {
		if appID, ok := objToApp[strings.ToLower(resourceID)]; ok && appID != "" {
			return appID
		}
		return strings.ToLower(resourceID)
	}
	for _, g := range r.Grants {
		m.note(g.Where, "permission grant")
		if g.ClientID == "" {
			continue
		}
		a := m.get(g.ClientID)
		a.at(g.File, g.Line)
		tenantWide := g.ConsentType != "Principal"
		p := perm{how: "delegated", resource: resolve(g.ResourceID), scope: model.ScopeUser, reach: "users", file: g.File, line: g.Line}
		if tenantWide {
			p.scope, p.reach = model.ScopeManaged, "tenant"
		} else if g.PrincipalID != nil && *g.PrincipalID != "" {
			p.principal = *g.PrincipalID
			a.granters[m.canon(p.principal)] = true
		}
		names := g.Scopes
		if len(names) == 0 && slices.Contains(g.Unreadable, "scope") {
			names = []string{"unreadable"}
		}
		for _, n := range names {
			q := p
			q.name = n
			a.perms = append(a.perms, q)
		}
	}
	for _, as := range r.AppRoleAssignments {
		m.note(as.Where, "application permission")
		switch strings.ToLower(as.PrincipalType) {
		case "user", "group":
			continue // access to the app, not a permission of it
		}
		if as.PrincipalID == "" {
			continue
		}
		a := m.get(as.PrincipalID)
		a.at(as.File, as.Line)
		res := strings.ToLower(as.ResourceID)
		name := as.AppRoleID
		if v, ok := roles[res][strings.ToLower(as.AppRoleID)]; ok && v != "" {
			name = v
		}
		a.perms = append(a.perms, perm{how: "application", resource: resolve(as.ResourceID), name: name, scope: model.ScopeManaged,
			reach: "tenant", file: as.File, line: as.Line})
	}
	blueprints := map[string]string{}
	for _, ai := range r.AgentIdentities {
		m.note(ai.Where, "agent identity")
		if ai.ObjectID == "" {
			continue
		}
		a := m.get(ai.ObjectID)
		a.identity = true
		a.enabled = mergeEnabled(a.enabled, ai.Enabled)
		if a.name == "" || ai.Name != "" && ai.Name < a.name {
			a.name = ai.Name
		}
		a.at(ai.File, ai.Line)
		if ai.BlueprintAppID != "" {
			blueprints[a.id] = strings.ToLower(ai.BlueprintAppID)
		}
	}
	// The riskier reading: permissions granted to a blueprint belong to every
	// identity made from it.
	inherited := map[string][]perm{}
	for id, bp := range blueprints {
		for _, owner := range appsByAppID[bp] {
			for _, p := range m.apps[owner].perms {
				p.inherited = true
				inherited[id] = append(inherited[id], p)
			}
		}
	}
	for id, ps := range inherited {
		m.apps[id].perms = append(m.apps[id].perms, ps...)
	}
	for _, a := range m.apps {
		a.notInExp = spGiven && !listed[a.id] && !a.identity
	}
	for _, o := range r.OwnerLinks {
		m.note(o.Where, "owner")
		if a := m.apps[strings.ToLower(o.AppID)]; a != nil && o.PrincipalID != "" {
			a.owners = append(a.owners, ownerRef{id: o.PrincipalID, role: o.Role})
		}
	}
	for _, u := range r.Users {
		m.note(u.Where, "user")
	}
	entraApps := len(r.Grants)+len(r.AppRoleAssignments)+len(r.AgentIdentities) > 0
	if len(blueprints) > 0 {
		m.info = append(m.info, "agent identities inherit the permissions of their blueprint; the access they have may be more than the export shows")
	}
	if !spGiven && entraApps {
		m.info = append(m.info, "no entra-service-principals file: app names are unknown, so only agent identities and apps with a broad permission are listed")
	}
}

func (m *mapper) ids() []string {
	var ids []string
	for id := range m.apps {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// canon names a user the same way whatever key a file used for it.
func (m *mapper) canon(key string) string {
	if u, ok := m.dir.lookup(key); ok && u.ID != "" {
		return strings.ToLower(u.ID)
	}
	return strings.ToLower(key)
}
