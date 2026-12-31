package scaffold

import (
	"regexp"

	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// serverMaps are the env and headers maps of a server or outside agent, which
// their own readers turn into credentials.
var serverMaps = regexp.MustCompile(`^/(context_servers|agent_servers)/[^/]+/(command/)?(env|headers)$|` +
	// The keys here are tool and extension names, not settings that hold secrets.
	`^/agent/profiles/[^/]+/(context_servers/[^/]+/)?tools$|^/agent/tool_permissions/tools$|^/auto_install_extensions$`)

// SecretMembers records every member with a secret-like name outside the
// server maps: a literal or a reference, wherever a tool puts it.
func (s *Sink) SecretMembers(root *parse.Node) {
	seen := map[model.ID]bool{}
	root.Walk(func(ptr string, n *parse.Node) bool {
		if serverMaps.MatchString(ptr) {
			return false
		}
		if n.Kind != parse.Map {
			return true
		}
		named := &parse.Node{Kind: parse.Map, Line: n.Line}
		for _, e := range n.Entries {
			if mcpconf.SecretKey(e.Key) {
				named.Entries = append(named.Entries, e)
			}
		}
		for _, c := range mcpconf.MapCreds(s.Ctx, named, ptr, model.PlaceConfigLiteral, model.PlaceEnvReference) {
			if !seen[c.ID] {
				seen[c.ID] = true
				s.Add(c)
			}
		}
		return true
	})
}
