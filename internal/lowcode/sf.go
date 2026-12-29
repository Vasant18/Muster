package lowcode

import (
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// sfNext reports a query result that says more records exist: done is false,
// or totalSize is larger than the records given. The member names are those of
// the sf command's JSON output.
func sfNext(root *parse.Node) bool {
	for _, m := range sfResults(root) {
		for _, d := range m.All("done") {
			if d.Kind == parse.Bool && d.Value == "false" {
				return true
			}
		}
		for _, t := range m.All("totalSize") {
			if t.Kind != parse.Number {
				continue
			}
			total, err := strconv.Atoi(t.Value)
			if err != nil {
				return true
			}
			for _, rec := range m.All("records") {
				if rec.Kind == parse.List && total > len(rec.Items) {
					return true
				}
			}
		}
	}
	return false
}

// sfResults lists the objects that can hold a query result: the root and the
// members named result.
func sfResults(root *parse.Node) []*parse.Node {
	if root == nil || root.Kind != parse.Map {
		return nil
	}
	out := []*parse.Node{root}
	for _, r := range root.All("result") {
		if r.Kind == parse.Map {
			out = append(out, r)
		}
	}
	return out
}

// sfCredentialCheck refuses a file that holds an access token, which is what
// sf org display writes. Only member names decide: no value is looked at.
func sfCredentialCheck(f File, data []byte) error {
	trim := strings.TrimLeft(string(head(data, 64)), " \t\r\n")
	if trim == "" || (trim[0] != '{' && trim[0] != '[') {
		return nil
	}
	docs, _, err := jsonDocs(f, data, MaxRows)
	if err != nil {
		return nil // the table reader refuses it with the right words
	}
	var found bool
	for _, d := range docs {
		d.root.Walk(func(_ string, n *parse.Node) bool {
			if n.Kind == parse.Map {
				for _, e := range n.Entries {
					if k := norm(e.Key); k == "accesstoken" || k == "refreshtoken" || k == "sfdxauthurl" {
						found = true
					}
				}
			}
			return !found
		})
	}
	if found {
		return refuse(f, 0, catCredentials, "this file holds an access token (it looks like the result of sf org display); delete it and use the query in the export steps, which gives the organisation ID without a token")
	}
	return nil
}

func (r *rd) sfOrg(i int, x *read) error {
	acct := r.opt.Account
	if len(acct) != 15 && len(acct) != 18 {
		return refuse(x.file, 0, catAccount, "--account must be the 15 or 18 character organisation ID, not %s", quote(acct))
	}
	if len(x.t.rows) != 1 {
		return refuse(x.file, 0, catAccount, "sf-org must hold exactly one organisation; it holds %d", len(x.t.rows))
	}
	rw := x.t.rows[0]
	var un unreadable
	id := x.b.str(rw, "id", &un)
	if len(id) != 15 && len(id) != 18 || strings.ContainsFunc(id, func(c rune) bool { return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') }) {
		return refuse(x.file, rw.line, catMalformed, "the organisation ID is not 15 or 18 letters and digits")
	}
	if id[:15] != acct[:15] {
		return refuse(x.file, rw.line, catAccount, "the file is organisation %s and --account is %s", quote(id), quote(acct))
	}
	switch x.b.tri(rw, "sandbox", &un) {
	case Yes:
		r.orgEnv = "sandbox"
	case No:
		r.orgEnv = "production"
	default:
		r.orgEnv = "unknown"
	}
	r.files[i].rows = 1
	return nil
}

func (r *rd) sfAgents(i int, x *read) {
	skipped := 0
	for _, rw := range x.t.rows {
		var un unreadable
		b := x.b
		dev := b.str(rw, "developer", &un)
		if dev == "" {
			continue
		}
		typ := b.str(rw, "type", &un)
		if strings.EqualFold(typ, "Bot") {
			skipped++
			continue
		}
		a := Agent{Where: Where{File: i, Line: rw.line, Unreadable: un}, ID: strings.ToLower(dev), Kind: KindAgentforce, Name: b.str(rw, "label", &un),
			State: "unknown", AgentType: b.str(rw, "agenttype", &un), Created: b.str(rw, "created", &un)}
		a.Audience, a.RunAs = audienceOf(typ, a.AgentType, "")
		r.imp.Rows.Agents = append(r.imp.Rows.Agents, a)
		r.owner(i, rw.line, a.ID, b.str(rw, "creator", &un), "creator")
	}
	if skipped > 0 {
		r.notef("agentforce-agents: %d classic bots (type Bot) are not agents and were left out", skipped)
	}
	r.files[i].rows = len(x.t.rows)
}

// audienceOf says who can talk to an agent and whose identity it acts with,
// from its type as the files write it.
func audienceOf(typ, agentType, user string) (string, *RunAs) {
	t, a := strings.ToLower(typ), strings.ToLower(agentType)
	switch {
	case t == "externalcopilot" || strings.Contains(a, "service"):
		return "external", &RunAs{Kind: "agent-user", User: user}
	case t == "internalcopilot" || strings.Contains(a, "employee"):
		return "internal", &RunAs{Kind: "invoking-user"}
	}
	return "unknown", &RunAs{Kind: "unknown", User: user}
}

const permissionColumn = "permissionset.permissions"

func (r *rd) sfPermissions(i int, x *read) {
	var cols []column
	for _, c := range x.t.columns {
		if strings.HasPrefix(c.norm, permissionColumn) {
			cols = append(cols, c)
		}
	}
	x.b.unknown = filterUnknown(x.b.unknown, cols)
	for _, rw := range x.t.rows {
		var un unreadable
		g := Grant{Identity: x.b.str(rw, "assignee", &un), Set: x.b.str(rw, "set", &un), Via: "permission-set", Resolved: Yes}
		for _, c := range cols {
			if truthy(rw.cells[c.norm]) {
				name := c.name
				if len(name) >= len("PermissionSet.Permissions") && strings.EqualFold(name[:len("PermissionSet.Permissions")], "PermissionSet.Permissions") {
					name = name[len("PermissionSet.Permissions"):]
				}
				g.SystemPerms = append(g.SystemPerms, name)
			}
		}
		slicesSortCompact(&g.SystemPerms)
		if x.b.str(rw, "group", &un) != "" {
			g.Via = "permission-set-group"
			g.Resolved = Yes
			if len(cols) == 0 {
				g.Resolved = No
			}
		}
		g.Where = Where{File: i, Line: rw.line, Unreadable: un}
		r.imp.Rows.Grants = append(r.imp.Rows.Grants, g)
	}
	r.files[i].rows = len(x.t.rows)
}

func filterUnknown(unknown []string, cols []column) []string {
	var out []string
	for _, u := range unknown {
		keep := true
		for _, c := range cols {
			if c.name == u {
				keep = false
			}
		}
		if keep {
			out = append(out, u)
		}
	}
	return out
}
