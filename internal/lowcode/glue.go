package lowcode

import (
	"regexp"
	"slices"
)

var lineMember = regexp.MustCompile(`"line":[0-9]+,?`)

func slicesSortCompact(s *[]string) {
	slices.Sort(*s)
	*s = slices.Compact(*s)
}

// notEvaluated lists the rules the files of this set cannot decide.
func notEvaluated(platform string, has map[Kind]bool) []NotEvaluated {
	var out []NotEvaluated
	add := func(rule, reason string) { out = append(out, NotEvaluated{Rule: rule, Reason: reason}) }
	switch platform {
	case Zapier:
		add("MS-022", "Zapier hosts its MCP server itself; no export holds an address or its authentication")
		add("MS-023", "Zapier hosts its MCP server itself; no export holds an address")
		add("MS-087", "the export does not list the tools of an AI step")
		add("MS-088", "no export holds the scopes of a connection")
	case Agentforce:
		add("MS-010", "instructions and flows are not read")
		add("MS-022", "an MCP action names a registered tool and no address")
		add("MS-023", "an MCP action names a registered tool and no address")
		add("MS-086", "the files do not say which channel an agent is on")
		add("MS-087", "actions call named Apex and flows, whose code is not read")
		if !has[SalesforcePermissions] {
			add("MS-088", "no salesforce-permissions file: the permissions of the agent user are not known")
		}
	}
	return out
}

// platformNotices adds the statements about what the set does not show.
func (r *rd) platformNotices(has map[Kind]bool) {
	switch r.opt.Platform {
	case N8n:
		r.notef("n8n exports carry no account identifier: the account is the name the operator gave, and a file from another instance is not detected")
		if !has[N8nUsers] {
			r.notef("no n8n-users file: owners are not checked against users; MS-089 is decided with owners.csv only")
		}
	case Zapier:
		r.notef("Zapier exports carry no account identifier: the account is the name the operator gave, and a file from another account is not detected")
		if !r.opt.Complete {
			r.notef("the Zap export is not stated complete (--complete): it may hold only some users' Zaps, so it never shows that a Zap does not exist")
		}
		if !has[ZapierMembers] && !has[ZapierConnections] {
			r.notef("no zapier-members or zapier-connections file: owners are not checked; MS-089 is decided with owners.csv only")
		}
		r.notef("Zap steps are not joined to connections: the export members that would do so are not documented, so no connection owner is taken for a Zap")
	case Agentforce:
		if !has[SalesforceUsers] {
			r.notef("no salesforce-users file: agent creators are not checked against users; MS-089 is decided with owners.csv only")
		}
		if !has[SalesforcePermissions] {
			r.notef("no salesforce-permissions file: MS-088 is not evaluated")
		}
	}
}
