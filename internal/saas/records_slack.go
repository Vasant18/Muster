package saas

import (
	"slices"

	"github.com/Vasant18/muster/internal/model"
)

func (m *mapper) slack() {
	installed := map[string]bool{}
	for _, row := range m.imp.Rows.SlackApps {
		m.note(row.Where, "app")
		if row.AppID == "" {
			continue
		}
		a := m.get(row.AppID)
		a.at(row.File, row.Line)
		if a.name == "" || row.Name != "" && row.Name < a.name {
			a.name = row.Name
		}
		a.enabled = mergeEnabled(a.enabled, Unknown)
		if row.State == "installed" {
			installed[a.id] = true
		}
		for _, s := range row.Scopes {
			p := perm{how: "delegated", name: s.Name, scope: model.ScopeUser, reach: "users", file: row.File, line: row.Line}
			if s.TokenType == "bot" {
				p.how, p.scope = "application", model.ScopeManaged // a bot token is not tied to a user
			}
			a.perms = append(a.perms, p)
		}
		if len(row.Scopes) == 0 || slices.Contains(row.Unreadable, "scopes") {
			a.perms = append(a.perms, perm{how: "delegated", name: "unreadable", scope: model.ScopeUser, reach: "users", file: row.File, line: row.Line})
		}
	}
	for id, a := range m.apps {
		a.approvedOnly = !installed[id]
	}
}
