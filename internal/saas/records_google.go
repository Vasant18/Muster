package saas

import (
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

func (m *mapper) google() {
	m.users(GoogleUsers)
	m.apps = map[string]*app{}
	r := m.imp.Rows
	for _, row := range r.GoogleApps {
		m.note(row.Where, "app")
		if row.ClientID == "" {
			continue
		}
		a := m.get(row.ClientID)
		a.at(row.File, row.Line)
		if a.name == "" || row.Name != "" && row.Name < a.name {
			a.name = row.Name
		}
		access := strings.ToLower(row.Access)
		state := Yes
		switch {
		case strings.Contains(access, "blocked"):
			state = No
		case access == "":
			state = Unknown
		}
		a.enabled = mergeEnabled(a.enabled, state)
		scope := model.ScopeUser
		if strings.HasPrefix(access, "trusted") {
			scope = model.ScopeManaged
		}
		names := row.Scopes
		if len(names) == 0 {
			names = []string{"unreadable"} // a blank cell means Google did not say
		}
		for _, n := range names {
			a.perms = append(a.perms, perm{how: "delegated", name: n, scope: scope, reach: "users", file: row.File, line: row.Line})
		}
	}
	for _, t := range r.Tokens {
		m.note(t.Where, "token")
		if t.ClientID == "" {
			continue
		}
		a := m.get(t.ClientID)
		a.at(t.File, t.Line)
		if a.name == "" || t.Name != "" && t.Name < a.name {
			a.name = t.Name
		}
		if t.UserKey != "" {
			a.granters[m.canon(t.UserKey)] = true
		}
		names := t.Scopes
		if len(names) == 0 {
			names = []string{"unreadable"}
		}
		for _, n := range names {
			a.perms = append(a.perms, perm{how: "delegated", name: n, scope: model.ScopeUser, principal: t.UserKey, reach: "users", file: t.File, line: t.Line})
		}
	}
	for _, u := range r.Users {
		m.note(u.Where, "user")
	}
	m.judge("google-workspace", m.ids())
}
