package saas

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// A GitHub export is the JSON the REST API returns; the headers of a CSV copy
// of it are not documented.
var githubSpecs = map[Kind][]field{
	GitHubInstallations: {
		f("id", true, "id"),
		f("appId", false, "app_id"),
		f("appSlug", false, "app_slug"),
		f("account", true, "account", "account.login"),
		f("selection", true, "repository_selection"),
		f("permissions", true, "permissions"),
		f("targetType", false, "target_type"),
		f("suspendedAt", false, "suspended_at"),
		f("createdAt", false, "created_at"),
		f("updatedAt", false, "updated_at"),
	},
	GitHubAudit: {
		f("action", true, "action"),
		f("actor", true, "actor"),
		f("name", false, "name"),
		f("integration", false, "integration"),
		f("selection", false, "repository_selection"),
		f("createdAt", false, "created_at", "@timestamp"),
	},
}

// One of these names must be present in a file of the kind.
var needOne = map[Kind][]string{GitHubInstallations: {"appId", "appSlug"}}

const (
	maxInstallPermissions = 1000
	githubInstallCreate   = "integration_installation.create"
)

func readGitHub(k Kind, b *binding, file int, rows *Rows) {
	skipped := 0
	for _, rw := range b.t.rows {
		var un unreadable
		switch k {
		case GitHubInstallations:
			in := Installation{ID: b.str(rw, "id", &un), AppID: b.str(rw, "appId", &un), AppSlug: b.str(rw, "appSlug", &un),
				TargetType: b.str(rw, "targetType", &un), SuspendedAt: b.str(rw, "suspendedAt", &un), CreatedAt: b.str(rw, "createdAt", &un),
				UpdatedAt: b.str(rw, "updatedAt", &un)}
			acct := b.get(rw, "account")
			if acct != nil && acct.Kind == parse.Map {
				in.AccountLogin = strAt(acct, "account", &un, "login")
			} else {
				in.AccountLogin = b.str(rw, "account", &un)
			}
			if !strings.EqualFold(in.AccountLogin, b.account) {
				b.err = refuse(b.file, rw.line, "line %d: the account.login is %s and the account is %s; this export is from another organisation",
					rw.line, quote(in.AccountLogin), quote(b.account))
				return
			}
			switch strings.ToLower(b.str(rw, "selection", &un)) {
			case "all":
				in.RepositorySelection = "all"
			case "selected":
				in.RepositorySelection = "selected"
			default:
				in.RepositorySelection = "unknown"
				un.add("repository_selection")
			}
			in.Permissions = permissionLevels(b.get(rw, "permissions"), &un)
			if len(in.Permissions) > maxInstallPermissions {
				b.err = refuse(b.file, rw.line, "line %d: an installation lists %d permissions; the limit is %d", rw.line, len(in.Permissions), maxInstallPermissions)
				return
			}
			if in.AppID == "" && in.AppSlug == "" {
				un.add("app_id")
			}
			in.Where = Where{File: file, Line: rw.line, Unreadable: un}
			rows.Installations = append(rows.Installations, in)
		case GitHubAudit:
			action := b.str(rw, "action", &un)
			if !strings.EqualFold(action, githubInstallCreate) {
				skipped++
				continue
			}
			ev := AuditInstall{Actor: b.str(rw, "actor", &un), Name: b.str(rw, "name", &un), Integration: b.str(rw, "integration", &un),
				Action: githubInstallCreate, CreatedAt: b.str(rw, "createdAt", &un), RepositorySelection: b.str(rw, "selection", &un)}
			ev.Where = Where{File: file, Line: rw.line, Unreadable: un}
			rows.AuditInstalls = append(rows.AuditInstalls, ev)
		}
	}
	if k == GitHubAudit {
		b.notices = append(b.notices, sprintf("github-audit: %d events of other actions were left out; only %s is read", skipped, githubInstallCreate))
	}
}

// permissionLevels reads the permissions object of an installation as pairs.
// A level that is not text is unreadable and kept as such.
func permissionLevels(n *parse.Node, un *unreadable) []PermissionLevel {
	n, ok := jsonCell(n)
	if n == nil || blank(n) {
		un.add("permissions")
		return []PermissionLevel{}
	}
	if !ok || n.Kind != parse.Map {
		un.add("permissions")
		return []PermissionLevel{}
	}
	out := make([]PermissionLevel, 0, len(n.Entries))
	for _, e := range n.Entries {
		lv, okLevel := scalar(e.Value)
		if !okLevel || lv == "" {
			un.add("permissions")
			lv = "unreadable"
		}
		out = append(out, PermissionLevel{Name: e.Key, Level: lv})
	}
	slices.SortFunc(out, func(a, b PermissionLevel) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Level, b.Level)
	})
	return out
}
