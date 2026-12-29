package saas

import (
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// The CSV column names are the ones the console shows; Slack does not document
// them, so they are unconfirmed until checked on a real export. The approved
// list is the response of admin.apps.approved.list.
var slackSpecs = map[Kind][]field{
	SlackApps: {
		f("appId", true, "App ID", "app_id"),
		f("name", true, "App name", "Name"),
		f("scopes", true, "Scopes", "Permissions"),
		f("date", false, "Installed on"),
	},
	SlackApproved: {
		f("app", true, "app"),
		f("scopes", true, "scopes"),
		f("date", false, "date_updated"),
	},
}

const slackSeps = " \t\r\n,;"

func readSlack(k Kind, b *binding, file int, rows *Rows) {
	for _, rw := range b.t.rows {
		var un unreadable
		a := SlackApp{State: "installed", Date: b.str(rw, "date", &un)}
		if k == SlackApproved {
			a.State = "approved"
			app := b.get(rw, "app")
			if app != nil && app.Kind != parse.Map && !blank(app) {
				un.add("app")
			}
			a.AppID, a.Name = strAt(app, "app", &un, "id"), strAt(app, "app", &un, "name")
			a.Scopes = slackScopes(b.get(rw, "scopes"), &un)
		} else {
			a.AppID, a.Name = b.str(rw, "appId", &un), b.str(rw, "name", &un)
			for _, s := range b.list(rw, "scopes", slackSeps, &un) {
				a.Scopes = append(a.Scopes, SlackScope{Name: s, TokenType: "unknown"})
			}
		}
		if a.AppID == "" {
			un.add("app_id")
		}
		if len(a.Scopes) == 0 {
			un.add("scopes") // a blank list means Slack did not say, not that there is no access
		}
		if a.Scopes == nil {
			a.Scopes = []SlackScope{}
		}
		a.Where = Where{File: file, Line: rw.line, Unreadable: un}
		rows.SlackApps = append(rows.SlackApps, a)
	}
}

// slackScopes reads the scopes of an approved app; each is a map of a name and
// the kind of token it is for.
func slackScopes(n *parse.Node, un *unreadable) []SlackScope {
	if n == nil || blank(n) {
		return nil
	}
	if n.Kind != parse.List {
		un.add("scopes")
		return nil
	}
	var out []SlackScope
	for _, it := range n.Items {
		s := SlackScope{TokenType: "unknown"}
		switch it.Kind {
		case parse.String:
			s.Name = strings.TrimSpace(it.Value)
		case parse.Map:
			s.Name = strAt(it, "scopes", un, "name")
			switch strings.ToLower(strAt(it, "scopes", un, "token_type")) {
			case "bot":
				s.TokenType = "bot"
			case "user":
				s.TokenType = "user"
			}
		default:
			un.add("scopes")
			continue
		}
		if s.Name == "" {
			un.add("scopes")
			continue
		}
		out = append(out, s)
	}
	return out
}
