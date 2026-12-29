package export

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/safeout"
)

// The two files of the VEIL seed: the data plane's policy and the AgentShield
// policy. VEIL has two policy languages, and only AgentShield's can ask.
const (
	VeilPolicyFile = "veil-seed-policy.draft.toml"
	VeilAuthzFile  = "veil-seed-authz.draft.toml"
	// MaxVeilServers bounds both files; a server left out is denied.
	MaxVeilServers = 100
)

// Seed is a starting VEIL policy for one tenant.
type Seed struct {
	Policy []byte // for `veilctl policy push`: mcp rules, deny and log
	Authz  []byte // for `veilctl authz push`: roles and ask rules
}

// Tool names by class, written by hand. No name from a census file reaches
// them; a catalogue entry's own tool names are added for that server.
var (
	execTools  = matcher{label: "shell commands", prefix: []string{"exec", "run_", "run-", "shell", "bash", "eval", "spawn", "start_process"}, contains: []string{"shell", "command"}}
	identTools = matcher{label: "identity changes", prefix: []string{"create_user", "delete_user", "add_user", "grant", "revoke", "assign_role", "create_role", "update_role", "set_permission", "create_token", "create_key", "rotate_key", "create_service_account", "create_access_key"}, contains: []string{"_iam", "_permission"}}
	credTools  = matcher{label: "credential reads", prefix: []string{"get_token", "read_token"}, contains: []string{"secret", "credential", "password", "private_key", "api_key", "access_key"}}
	sendTools  = matcher{label: "sending", prefix: []string{"send", "post", "publish", "reply", "forward", "notify", "broadcast", "upload", "share"}, contains: []string{"_send", "send_", "_post", "post_", "_reply"}}
	keepTools  = matcher{label: "storing", prefix: []string{"store", "save", "remember", "create_memory", "add_memory", "write_memory", "update_memory", "create_entities", "create_relations", "add_observations"}}
)

// askWhy says why a finding of a rule makes a server ask first.
var askWhy = map[string]string{
	"MS-020": "unpinned package",
	"MS-021": "package from an unusual source",
	"MS-022": "no authentication",
	"MS-023": "unencrypted or addressed by IP",
	"MS-024": "trusted without asking",
}

// matcher is a set of tool names: whole names, prefixes and infixes.
type matcher struct {
	label                   string
	labels                  []string
	exact, prefix, contains []string
}

func (m matcher) empty() bool { return len(m.exact)+len(m.prefix)+len(m.contains) == 0 }

// what names the kinds of tool the matcher covers, for a comment.
func (m matcher) what() string {
	return strings.Join(slices.DeleteFunc(slices.Clone(m.labels), func(l string) bool { return l == "" }), ", ")
}

func (m matcher) add(o matcher) matcher {
	return matcher{labels: addAll(m.labels, append(slices.Clone(o.labels), o.label)), exact: addAll(m.exact, o.exact), prefix: addAll(m.prefix, o.prefix), contains: addAll(m.contains, o.contains)}
}

func addAll(a, b []string) []string {
	for _, x := range b {
		if !slices.Contains(a, x) {
			a = append(a, x)
		}
	}
	return a
}

// cel is the condition "the tool is one of these", over the variable v.
func (m matcher) cel(v string) string {
	var parts []string
	for _, x := range m.exact {
		parts = append(parts, v+" == "+safeout.CELString(model.T(x)))
	}
	for _, x := range m.prefix {
		parts = append(parts, v+".startsWith("+safeout.CELString(model.T(x))+")")
	}
	for _, x := range m.contains {
		parts = append(parts, v+".contains("+safeout.CELString(model.T(x))+")")
	}
	return "(" + strings.Join(parts, " || ") + ")"
}

// seedServer is every record of one server name, merged.
type seedServer struct {
	lit     string // CEL literal of the name; the key
	scope   string // the name as a VEIL permission, or ""
	tag     string
	classes map[model.Class]bool
	why     map[string]bool
	agents  map[model.ID]bool
	entries map[string]bool // catalogue keys
	// first record's identity, to see two records of one name disagree
	pkg, host, cmd model.Text
	conflict       bool
	deny, ask      matcher
	askAll         bool
}

// VeilSeed is the starting policy for the latest census of one tenant: the
// servers its agents use are allowed, the dangerous tools of each are denied,
// and what needs a person is asked about. Everything is a draft in monitor
// mode; Muster applies nothing. cat gives per-tool classes (nil: built-in).
func VeilSeed(s report.Snapshot, cat *catalog.Catalog) Seed {
	if cat == nil {
		if c, err := catalog.Builtin(); err == nil {
			cat = c
		} else {
			cat = &catalog.Catalog{}
		}
	}
	s, foreign := s.OwnOnly()
	ix := index(s)
	all, unusable := seedServers(s, ix, cat)
	total := len(all)
	left := 0
	if len(all) > MaxVeilServers {
		left = len(all) - MaxVeilServers
		all = all[:MaxVeilServers]
	}
	head := veilHeader(s, foreign, total, len(all), left, unusable)
	return Seed{Policy: seedPolicy(head, all), Authz: seedAuthz(head, s, ix, cat, all)}
}

func veilHeader(s report.Snapshot, foreign, total, listed, left, unusable int) string {
	var o strings.Builder
	o.WriteString("# DRAFT from Muster census " + comment(s.TakenAt.UTC().Format(time.RFC3339)) + "; review before use\n")
	o.WriteString("# Tenant " + comment(s.Tenant) + ". Nothing here has been applied.\n")
	o.WriteString(fmt.Sprintf("# MCP servers in the census: %d. In this file: %d.", total, listed))
	if left > 0 {
		o.WriteString(fmt.Sprintf(" Left out: %d, over the limit of %d.", left, MaxVeilServers))
	}
	if unusable > 0 {
		o.WriteString(fmt.Sprintf(" Left out: %d records whose name cannot be written safely.", unusable))
	}
	o.WriteString(" A server not listed is denied.\n")
	if foreign > 0 {
		o.WriteString(fmt.Sprintf("# %d records of another tenant were left out; the caller gave the seed more than one tenant's data.\n", foreign))
	}
	return o.String()
}

// seedServers merges the server records by name. A name the agents of two
// definitions share asks first, and a server no capability came from is
// treated as one whose tools are unknown.
func seedServers(s report.Snapshot, ix *plan, cat *catalog.Catalog) (out []*seedServer, unusable int) {
	byLit := map[string]*seedServer{}
	byID := map[model.ID]*seedServer{}
	for _, r := range s.Records {
		m, ok := r.(*model.McpServer)
		if !ok {
			continue
		}
		lit, ok := safeout.CELName(m.Name)
		if !ok {
			unusable++
			continue
		}
		sv := byLit[lit]
		if sv == nil {
			sv = &seedServer{lit: lit, classes: map[model.Class]bool{}, why: map[string]bool{},
				agents: map[model.ID]bool{}, entries: map[string]bool{}, pkg: m.Package, host: m.RemoteHost, cmd: m.Command}
			sum := sha256.Sum256([]byte(lit))
			sv.tag = hex.EncodeToString(sum[:4])
			if w, ok := safeout.ShellWord(m.Name); ok && veilName.MatchString(w) {
				sv.scope = w
			}
			byLit[lit] = sv
			out = append(out, sv)
		} else if !sv.pkg.Equal(m.Package) || !sv.host.Equal(m.RemoteHost) || !sv.cmd.Equal(m.Command) {
			sv.conflict = true
		}
		byID[m.ID] = sv
		if m.CatalogEntry != "" {
			sv.entries[m.CatalogEntry] = true
		}
		for _, id := range m.UsedBy {
			if a := ix.agentOf(id); a != "" {
				sv.agents[a] = true
			}
		}
	}
	for _, r := range s.Records {
		switch x := r.(type) {
		case *model.Context:
			for _, id := range slices.Concat(x.Servers, x.ActiveServers) {
				if sv := byID[id]; sv != nil {
					sv.agents[x.Agent] = true
				}
			}
		case *model.Capability:
			for _, id := range x.DerivedFrom {
				if sv := byID[id]; sv != nil && x.Class.Valid() {
					sv.classes[x.Class] = true
				}
			}
		}
	}
	for _, f := range s.Findings {
		if sv := byID[f.Subject]; sv != nil && f.State != model.StateFixed && askWhy[f.Rule] != "" {
			sv.why[f.Rule] = true
		}
	}
	slices.SortFunc(out, func(a, b *seedServer) int { return strings.Compare(a.lit, b.lit) })
	for _, sv := range out {
		sv.decide(cat)
	}
	return out, unusable
}

// decide turns what the census knows of a server into what the policy does.
func (sv *seedServer) decide(cat *catalog.Catalog) {
	if len(sv.classes) == 0 || sv.classes[model.UnknownTools] {
		sv.why["unknown"] = true
	}
	if sv.conflict {
		sv.why["conflict"] = true
	}
	sv.askAll = len(sv.why) > 0
	for _, c := range model.Classes {
		if !sv.classes[c] {
			continue
		}
		switch c {
		case model.ExecuteCode:
			sv.deny = sv.deny.add(execTools)
		case model.ManageIdentity:
			sv.deny = sv.deny.add(identTools)
		case model.ReadPrivateData:
			sv.deny = sv.deny.add(credTools)
		case model.CommunicateOut:
			sv.ask = sv.ask.add(sendTools)
		case model.Persist:
			sv.ask = sv.ask.add(keepTools)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(sv.entries)) {
		e, ok := cat.Server(key)
		if !ok {
			continue
		}
		for _, tool := range slices.Sorted(maps.Keys(e.PerTool)) {
			for _, c := range e.PerTool[tool] {
				if !sv.classes[c] {
					continue
				}
				switch c {
				case model.ExecuteCode, model.ManageIdentity:
					sv.deny.exact = addAll(sv.deny.exact, []string{tool})
					sv.deny.labels = addAll(sv.deny.labels, []string{"catalogue tools"})
				case model.CommunicateOut, model.Persist:
					sv.ask.exact = addAll(sv.ask.exact, []string{tool})
					sv.ask.labels = addAll(sv.ask.labels, []string{"catalogue tools"})
				}
			}
		}
	}
}

// reasons is the comment text for why a server asks first.
func (sv *seedServer) reasons() string {
	var parts []string
	for _, r := range slices.Sorted(maps.Keys(sv.why)) {
		switch r {
		case "unknown":
			parts = append(parts, "tools not known")
		case "conflict":
			parts = append(parts, "one name, different definitions")
		default:
			parts = append(parts, r+" "+askWhy[r])
		}
	}
	return strings.Join(parts, ", ")
}

func (sv *seedServer) classNames() string {
	var names []string
	for _, c := range model.Classes {
		if sv.classes[c] {
			names = append(names, string(c))
		}
	}
	if len(names) == 0 {
		return "none found"
	}
	return strings.Join(names, ", ")
}

// ruleNames hands out rule names: a kind and the short hash of the server's
// name, so that no text from a file is in a name.
type ruleNames map[string]bool

func (u ruleNames) name(kind string, sv *seedServer) string {
	n := kind + "-" + sv.tag
	for i := 2; u[n]; i++ {
		n = fmt.Sprintf("%s-%s-%d", kind, sv.tag, i)
	}
	u[n] = true
	return n
}

func tomlRule(o *strings.Builder, table, name, when, key, val string) {
	o.WriteString("[[" + table + "]]\n")
	o.WriteString("name = \"" + name + "\"\n")
	o.WriteString("when = " + safeout.TOMLString(model.T(when)) + "\n")
	o.WriteString(key + " = \"" + val + "\"\n")
}

// seedPolicy is the data plane's policy. Rules run in order and the first
// deny or allow decides: denies, then the log rules for what asks, then one
// allow per server, and a default that denies the rest.
func seedPolicy(head string, servers []*seedServer) []byte {
	var o strings.Builder
	o.WriteString(head)
	o.WriteString("# Monitor mode only logs. Check the audit log, then set mode = \"enforce\".\n")
	o.WriteString("# A log rule marks a call that AgentShield asks a person about; push veil-seed-authz.draft.toml too.\n")
	o.WriteString("# A rule names a server as the agents' configuration does; use the MCP route's name where VEIL calls it something else.\n")
	o.WriteString("mode = \"monitor\"\n\n[mcp]\ndefault = \"deny\"\n")
	if len(servers) == 0 {
		o.WriteString("\n# No MCP server was found, so every MCP call is denied.\n")
	}
	used := ruleNames{}
	for _, sv := range servers {
		if sv.deny.empty() {
			continue
		}
		o.WriteString("\n# " + sv.lit + ": denies " + sv.deny.what() + "\n")
		tomlRule(&o, "mcp.rules", used.name("deny", sv), "server == "+sv.lit+" && "+sv.deny.cel("tool"), "action", "deny")
	}
	for _, sv := range servers {
		switch {
		case sv.askAll:
			o.WriteString("\n# " + sv.lit + ": asks first (" + sv.reasons() + ")\n")
			tomlRule(&o, "mcp.rules", used.name("ask", sv), "server == "+sv.lit, "action", "log")
		case !sv.ask.empty():
			o.WriteString("\n# " + sv.lit + ": asks first for " + sv.ask.what() + "\n")
			tomlRule(&o, "mcp.rules", used.name("ask", sv), "server == "+sv.lit+" && "+sv.ask.cel("tool"), "action", "log")
		}
	}
	for _, sv := range servers {
		o.WriteString("\n# " + sv.lit + ": seen in the census, classes " + sv.classNames() + "\n")
		tomlRule(&o, "mcp.rules", used.name("allow", sv), "server == "+sv.lit, "action", "allow")
	}
	return []byte(o.String())
}

// seedAuthz is the AgentShield policy: one role per suggested role, with the
// servers its agents use, and the rules that ask. A name VEIL cannot use as a
// permission is not allowed there, so its calls are refused.
func seedAuthz(head string, s report.Snapshot, ix *plan, cat *catalog.Catalog, servers []*seedServer) []byte {
	var o strings.Builder
	o.WriteString(head)
	o.WriteString("# Register each agent with the role it has in agentshield-plan.sh. An agent with no role is denied.\n")
	o.WriteString("# A role gives every server that any agent of that role uses; narrow it for one agent by giving that agent its own role.\n")
	o.WriteString("anonymous = \"deny\"\napproval_ttl = \"10m\"\napprovers = 1\n")

	type grant struct{ allow, ask []string }
	roles := map[string]*grant{}
	for _, a := range ix.agents {
		role := cat.RoleFor(ix.classes[a.ID]).Name
		if !veilName.MatchString(role) {
			continue
		}
		for _, sv := range servers {
			if sv.scope == "" || !sv.agents[a.ID] {
				continue
			}
			g := roles[role]
			if g == nil {
				g = &grant{}
				roles[role] = g
			}
			perm := sv.scope + ":*"
			list := &g.allow
			if sv.askAll {
				list = &g.ask
			}
			if !slices.Contains(*list, perm) {
				*list = append(*list, perm)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(roles)) {
		g := roles[name]
		slices.Sort(g.allow)
		slices.Sort(g.ask)
		o.WriteString("\n[[role]]\nname = \"" + name + "\"\n")
		if len(g.allow) > 0 {
			o.WriteString("allow = " + tomlList(g.allow) + "\n")
		}
		if len(g.ask) > 0 {
			o.WriteString("ask = " + tomlList(g.ask) + "\n")
		}
	}
	if len(roles) == 0 {
		o.WriteString("\n# No agent uses a server whose name VEIL can use as a permission, so no role is defined.\n")
	}
	used := ruleNames{}
	for _, sv := range servers {
		if sv.scope == "" {
			continue
		}
		if !sv.deny.empty() {
			o.WriteString("\n# " + sv.lit + ": denies " + sv.deny.what() + "\n")
			tomlRule(&o, "rule", used.name("deny", sv), "call.server == "+sv.lit+" && "+sv.deny.cel("call.tool"), "effect", "deny")
		}
		if !sv.askAll && !sv.ask.empty() {
			o.WriteString("\n# " + sv.lit + ": asks for " + sv.ask.what() + "\n")
			tomlRule(&o, "rule", used.name("ask", sv), "call.server == "+sv.lit+" && "+sv.ask.cel("call.tool"), "effect", "ask")
		}
	}
	return []byte(o.String())
}

func tomlList(items []string) string {
	q := make([]string, len(items))
	for i, x := range items {
		q[i] = safeout.TOMLString(model.T(x))
	}
	return "[" + strings.Join(q, ", ") + "]"
}
