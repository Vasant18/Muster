package saas

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

func (m *mapper) github() {
	m.byLogin = true
	m.users() // no GitHub users export exists: owners are never checked
	r := m.imp.Rows
	byName := map[string]string{} // lower-case slug or app ID -> agent key
	for _, in := range r.Installations {
		m.note(in.Where, "installation")
		key := strings.ToLower(in.AppID)
		if key == "" {
			key = strings.ToLower(in.AppSlug)
		}
		if key == "" {
			continue
		}
		a := m.get(key)
		a.at(in.File, in.Line)
		name := in.AppSlug
		if name == "" {
			name = in.AppID
		}
		if a.name == "" || name < a.name {
			a.name = name
		}
		for _, n := range []string{in.AppID, in.AppSlug} {
			if n != "" {
				byName[strings.ToLower(n)] = key
			}
		}
		state := Yes
		if in.SuspendedAt != "" {
			state = No
		}
		a.enabled = mergeEnabled(a.enabled, state)
		reach := "users"
		if in.RepositorySelection != "selected" {
			reach = "tenant" // all repositories, or a value that says neither: the riskier reading
		}
		if reach == "tenant" {
			a.reach = "tenant"
		}
		for _, p := range in.Permissions {
			a.perms = append(a.perms, perm{how: "application", name: p.Name + ":" + p.Level, scope: model.ScopeManaged, reach: reach, file: in.File, line: in.Line})
		}
	}
	installers := map[string][]string{}
	for _, ev := range r.AuditInstalls {
		m.note(ev.Where, "audit event")
		for _, n := range []string{ev.Name, ev.Integration} {
			if key, ok := byName[strings.ToLower(n)]; ok && ev.Actor != "" && !slices.Contains(installers[key], ev.Actor) {
				installers[key] = append(installers[key], ev.Actor)
			}
		}
	}
	for key, actors := range installers {
		a := m.apps[key]
		slices.Sort(actors)
		if len(actors) == 1 {
			a.owners = append(a.owners, ownerRef{id: actors[0], role: "owner"})
		} else {
			a.ownerNote = itoa(len(actors)) + " users installed the app"
		}
	}
}
