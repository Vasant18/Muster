package continuedev

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const (
	maxRules     = 1000
	maxHosts     = 100
	maxProviders = 20
)

// known are the top-level members of config.yaml, a block, config.json and
// .continuerc.json.
var known = []string{"name", "version", "schema", "$schema", "description", "metadata", "models", "context", "rules", "prompts",
	"docs", "mcpServers", "data", "mergeBehavior", "env", "requestOptions", "tabAutocompleteModel", "tabAutocompleteOptions",
	"embeddingsProvider", "reranker", "contextProviders", "slashCommands", "customCommands", "systemMessage", "completionOptions",
	"allowAnonymousTelemetry", "disableIndexing", "disableSessionTitles", "experimental", "ui", "agents", "tools"}

// config reads a config or a block file: the two have the same shape.
func (r *reader) config() {
	path := slashed(r.In.File.Path.Raw())
	format := parse.JSON5
	if low := strings.ToLower(path); strings.HasSuffix(low, ".yaml") || strings.HasSuffix(low, ".yml") {
		format = parse.YAML
	}
	root := r.Parse(format)
	if root == nil {
		return
	}
	c := r.FileContext()
	if r.In.File.Kind != KindBlock || !strings.Contains(path, "/.continue/mcpServers/") || !r.bare(c, root, path) {
		r.document(c, root)
	}
	if len(c.Servers) > 0 {
		r.Mode(c, r.Scope(), model.ModeMcpState, "known")
	}
	r.summarise(c)
}

func (r *reader) document(c *model.Context, root *parse.Node) {
	for _, v := range root.All("mcpServers") {
		r.serverList(c, v, "/mcpServers")
	}
	r.lists(c, root)
	if root.Kind == parse.Map {
		top := &parse.Node{Kind: parse.Map, Line: root.Line}
		for _, e := range root.Entries {
			if e.Key == "env" || e.Key == "requestOptions" {
				top.Entries = append(top.Entries, e)
			}
		}
		r.addCreds(r.secrets(top, "", true))
		r.check(c, top, "", true)
	}
	r.mergeBehavior(root)
	r.Unknown(root, "", known, "")
}

// lists reads the block lists other than mcpServers.
func (r *reader) lists(c *model.Context, root *parse.Node) {
	r.experimental(c, root)
	r.contextProviders(c, root)
	r.models(c, root)
	r.rules(root)
	r.data(c, root)
}

// bare reads a file of the mcpServers folder that has no mcpServers member, and
// says whether it held servers.
func (r *reader) bare(c *model.Context, root *parse.Node, path string) bool {
	if root.Has("mcpServers") {
		return false
	}
	server := func(n *parse.Node) bool {
		return n.Has("command") || n.Has("url") || n.Has("uses") || n.Has("transport")
	}
	note := func() {
		r.note("MS-901", collect.ReasonShape, "", root.Line, "servers are written without the mcpServers wrapper")
	}
	switch {
	case root.Kind == parse.List:
		note()
		r.serverList(c, root, "")
		return true
	case server(root):
		note()
		file := path[strings.LastIndexByte(path, '/')+1:]
		if i := strings.LastIndexByte(file, '.'); i > 0 {
			file = file[:i]
		}
		r.item(c, root, "", file, root.Line, false)
		r.lists(c, root)
		return true
	case root.Kind != parse.Map || !slices.ContainsFunc(root.Entries, func(e parse.Entry) bool { return server(e.Value) }):
		return false
	}
	note()
	servers := &parse.Node{Kind: parse.Map, Line: root.Line}
	rest := &parse.Node{Kind: parse.Map, Line: root.Line}
	var other []string
	for _, e := range root.Entries {
		switch {
		case server(e.Value):
			servers.Entries = append(servers.Entries, e)
		case e.Key != "name" && e.Key != "version" && e.Key != "schema":
			rest.Entries = append(rest.Entries, e)
			if !slices.Contains(known, e.Key) {
				other = append(other, e.Key)
			}
		}
	}
	r.serverList(c, servers, "")
	r.lists(c, rest)
	r.UnknownNames(root, "", other)
	return true
}

// serverList reads mcpServers: a list of servers and of blocks used by
// reference, or the map other tools write.
func (r *reader) serverList(c *model.Context, v *parse.Node, base string) {
	switch v.Kind {
	case parse.List:
		for i, it := range v.Items {
			if i >= mcpconf.MaxServers {
				r.unread(v.Line, base, len(v.Items)-i)
				break
			}
			r.item(c, it, base+"/"+scaffold.Itoa(i), scaffold.Itoa(i), it.Line, false)
		}
	case parse.Map:
		seen := map[string]int{}
		for _, e := range v.Entries {
			seen[e.Key]++
		}
		for i, e := range v.Entries {
			if i >= mcpconf.MaxServers {
				r.unread(v.Line, base, len(v.Entries)-i)
				break
			}
			r.item(c, e.Value, base+"/"+parse.EscapePointer(e.Key), e.Key, e.Line, seen[e.Key] > 1)
		}
	default:
		r.Shape(v, base, "list")
	}
}

func (r *reader) unread(line int, ptr string, n int) {
	r.note("MS-900", collect.ReasonServers, ptr, line, fmt.Sprintf("%d entries were not read", n))
}

// item reads one entry of a list or map of servers. fallback names it when it
// does not name itself.
func (r *reader) item(c *model.Context, n *parse.Node, ptr, fallback string, line int, ambiguous bool) {
	if n.Kind != parse.Map {
		r.Shape(n, ptr, "map")
		return
	}
	given := ""
	if v := n.Get("name"); v != nil {
		if s, ok := v.Str(); ok {
			given = s
		} else {
			r.Shape(v, ptr+"/name", "string")
		}
	}
	if n.Has("uses") {
		r.uses(c, n, ptr, given, fallback, line)
		return
	}
	if given == "" {
		given = fallback
	}
	r.server(c, given, n, ptr, line, ambiguous)
}

func (r *reader) server(c *model.Context, name string, n *parse.Node, ptr string, line int, ambiguous bool) {
	es, notes := mcpconf.ReadOne(r.Ctx, mcpconf.Short(name), n, ptr, line)
	for _, x := range es {
		x.Server.Ambiguous = x.Server.Ambiguous || ambiguous || n.Ambiguous("name")
	}
	for _, x := range notes {
		r.Note(x)
	}
	r.AddServers(c, es, always)
	r.check(c, n, ptr, false)
}

func always(mcpconf.Entry) bool { return true }

// adjust reads the members of a server entry that mcpconf does not.
func (r *reader) adjust(n *parse.Node, e *mcpconf.Entry) {
	ptr := e.Server.Evidence[0].Pointer.Raw()
	// mcpconf reads env only beside a command.
	e.Creds = append(e.Creds, r.secrets(n, ptr, e.URL != "")...)
	headers := false
	for _, o := range n.All("requestOptions") {
		for _, h := range o.All("headers") {
			headers = headers || h.Kind == parse.Map && len(h.Entries) > 0
		}
	}
	if headers && e.URL != "" && (e.Server.Auth == model.AuthUnknown || e.Server.Auth == model.AuthNone) {
		e.Server.Auth = model.AuthHeader
	}
	e.Server.Ambiguous = e.Server.Ambiguous || n.Ambiguous("requestOptions") || n.Ambiguous("uses")
}

// secrets are the credentials a map holds: members with a secret's name, env
// and requestOptions.
func (r *reader) secrets(m *parse.Node, ptr string, env bool) []*model.Credential {
	if m == nil || m.Kind != parse.Map {
		return nil
	}
	named := &parse.Node{Kind: parse.Map, Line: m.Line}
	for _, e := range m.Entries {
		if e.Key != "env" && e.Key != "requestOptions" && mcpconf.SecretKey(e.Key) {
			named.Entries = append(named.Entries, e)
		}
	}
	out := mcpconf.MapCreds(r.Ctx, named, ptr, model.PlaceConfigLiteral, model.PlaceEnvReference)
	if env {
		for _, v := range m.All("env") {
			out = append(out, mcpconf.MapCreds(r.Ctx, v, ptr+"/env", model.PlaceEnvLiteral, model.PlaceEnvReference)...)
		}
	}
	for _, o := range m.All("requestOptions") {
		for _, h := range o.All("headers") {
			out = append(out, mcpconf.MapCreds(r.Ctx, h, ptr+"/requestOptions/headers", model.PlaceHeaderLiteral, model.PlaceHeaderReference)...)
		}
		for _, cc := range o.All("clientCertificate") {
			out = append(out, mcpconf.SecretValueCreds(r.Ctx, cc, ptr+"/requestOptions/clientCertificate")...)
		}
	}
	return out
}

func (r *reader) addCreds(cs []*model.Credential) {
	for _, c := range cs {
		r.Add(c)
	}
}

// check notes env and requestOptions of the wrong kind, and certificate checking
// switched off.
func (r *reader) check(c *model.Context, m *parse.Node, ptr string, env bool) {
	if env {
		for _, v := range m.All("env") {
			if v.Kind != parse.Map {
				r.Shape(v, ptr+"/env", "map")
			}
		}
	}
	for _, o := range m.All("requestOptions") {
		at := ptr + "/requestOptions"
		if o.Kind != parse.Map {
			r.Shape(o, at, "map")
			continue
		}
		for _, key := range []string{"headers", "clientCertificate"} {
			for _, v := range o.All(key) {
				if v.Kind != parse.Map {
					r.Shape(v, at+"/"+key, "map")
				}
			}
		}
		for _, v := range o.All("verifySsl") {
			switch on, ok := v.Truth(); {
			case !ok:
				r.Shape(v, at+"/verifySsl", "bool")
			case !on:
				r.Mode(c, r.Scope(), model.ModeTLSVerification, "off")
			}
		}
	}
}

// each gives the items of a list member of root. A map or a text written in
// place of the list is noted and read as its one item.
func (r *reader) each(root *parse.Node, key string, fn func(it *parse.Node, ptr string)) {
	for _, v := range root.All(key) {
		switch v.Kind {
		case parse.List:
			for i, it := range v.Items {
				fn(it, "/"+key+"/"+scaffold.Itoa(i))
			}
		case parse.Map, parse.String:
			r.Shape(v, "/"+key, "list")
			fn(v, "/"+key)
		default:
			r.Shape(v, "/"+key, "list")
		}
	}
}

// with reads what a block used by reference is given.
func (r *reader) with(n *parse.Node, ptr string) {
	for _, w := range n.All("with") {
		if w.Kind != parse.Map {
			r.Shape(w, ptr+"/with", "map")
			continue
		}
		r.addCreds(mcpconf.MapCreds(r.Ctx, w, ptr+"/with", model.PlaceEnvLiteral, model.PlaceEnvReference))
	}
}

func (r *reader) models(c *model.Context, root *parse.Node) {
	var one func(m *parse.Node, ptr string)
	one = func(m *parse.Node, ptr string) {
		if m.Kind != parse.Map {
			r.Shape(m, ptr, "map")
			return
		}
		if m.Has("uses") {
			r.used++
			r.with(m, ptr)
			for _, o := range m.All("override") {
				r.model(c, o, ptr+"/override")
			}
		}
		r.model(c, m, ptr)
	}
	r.each(root, "models", one)
	for _, key := range []string{"tabAutocompleteModel", "embeddingsProvider", "reranker"} {
		for _, v := range root.All(key) {
			if v.Kind == parse.List {
				for i, it := range v.Items {
					one(it, "/"+key+"/"+scaffold.Itoa(i))
				}
				continue
			}
			one(v, "/"+key)
			for _, p := range v.All("params") {
				one(p, "/"+key+"/params")
			}
		}
	}
}

// model reads the credentials and the endpoint of one model.
func (r *reader) model(c *model.Context, m *parse.Node, ptr string) {
	if m.Kind != parse.Map {
		r.Shape(m, ptr, "map")
		return
	}
	r.addCreds(r.secrets(m, ptr, true))
	r.check(c, m, ptr, true)
	for _, b := range m.All("apiBase") {
		s, ok := b.Str()
		if !ok {
			r.Shape(b, ptr+"/apiBase", "string")
			continue
		}
		if host := mcpconf.SplitURL(s).Host; host != "" {
			r.endpoints[oneLine(host)] = true
		}
	}
}

func (r *reader) rules(root *parse.Node) {
	read, unread := 0, 0
	scan := func(t *parse.Node) {
		if read >= maxRules {
			unread++
			return
		}
		read++
		for _, n := range instructions.Scan(r.In, []byte(t.Value)) {
			if t.Line > 0 {
				n.Line = t.Line + max(n.Line-1, 0)
			}
			r.Note(n)
		}
	}
	r.each(root, "rules", func(it *parse.Node, ptr string) {
		switch it.Kind {
		case parse.String:
			scan(it)
		case parse.Map:
			if it.Has("uses") {
				r.used++
				r.with(it, ptr)
			}
			for _, t := range it.All("rule") {
				if t.Kind != parse.String {
					r.Shape(t, ptr+"/rule", "string")
					continue
				}
				scan(t)
			}
		default:
			r.Shape(it, ptr, "string")
		}
	})
	if unread > 0 {
		r.note("MS-900", collect.ReasonLimits, "/rules", 0, fmt.Sprintf("%d rules were not read", unread))
	}
}

// data reads where development data is sent.
func (r *reader) data(c *model.Context, root *parse.Node) {
	r.each(root, "data", func(it *parse.Node, ptr string) {
		if it.Kind != parse.Map {
			r.Shape(it, ptr, "map")
			return
		}
		if it.Has("uses") {
			r.used++
			r.with(it, ptr)
		}
		r.addCreds(r.secrets(it, ptr, true))
		r.check(c, it, ptr, true)
		for _, d := range it.All("destination") {
			s, ok := d.Str()
			if !ok {
				r.Shape(d, ptr+"/destination", "string")
				continue
			}
			if v := destination(s); v != "" {
				r.destinations[oneLine(v)] = true
			}
		}
	})
}

// destination is the host of a URL, or the path of a file.
func destination(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 1 && s[1] == ':' && !strings.Contains(s, "://") {
		return s
	}
	switch u := mcpconf.SplitURL(s); {
	case u.Scheme == "file":
		return u.Host + u.Path
	case u.Host == "":
		return u.Path
	default:
		return u.Host
	}
}

// contextProviders reads context (config.yaml) and contextProviders
// (config.json). An mcp provider is a server.
func (r *reader) contextProviders(c *model.Context, root *parse.Node) {
	for _, key := range []string{"context", "contextProviders"} {
		r.each(root, key, func(it *parse.Node, ptr string) {
			if it.Kind != parse.Map {
				r.Shape(it, ptr, "map")
				return
			}
			if it.Has("uses") {
				r.used++
				r.with(it, ptr)
			}
			mcp := slices.ContainsFunc(append(it.All("provider"), it.All("name")...), func(v *parse.Node) bool {
				return strings.EqualFold(strings.TrimSpace(v.Value), "mcp")
			})
			for _, p := range it.All("params") {
				at := ptr + "/params"
				if p.Kind != parse.Map {
					r.Shape(p, at, "map")
					continue
				}
				if mcp && (p.Has("command") || p.Has("url")) {
					r.server(c, "mcp", p, at, p.Line, false)
					continue
				}
				r.addCreds(r.secrets(p, at, true))
				r.check(c, p, at, true)
				for _, u := range p.All("url") {
					s, ok := u.Str()
					if !ok {
						r.Shape(u, at+"/url", "string")
						continue
					}
					if host := mcpconf.SplitURL(s).Host; host != "" {
						r.providers[oneLine(host)] = true
					}
				}
			}
		})
	}
}

// experimental reads the MCP servers of the older config.json.
func (r *reader) experimental(c *model.Context, root *parse.Node) {
	const base = "/experimental/modelContextProtocolServers"
	for _, x := range root.All("experimental") {
		if x.Kind != parse.Map {
			r.Shape(x, "/experimental", "map")
			continue
		}
		for _, v := range x.All("modelContextProtocolServers") {
			if v.Kind != parse.List {
				r.Shape(v, base, "list")
				r.serverList(c, v, base)
				continue
			}
			for i, it := range v.Items {
				if i >= mcpconf.MaxServers {
					r.unread(v.Line, base, len(v.Items)-i)
					break
				}
				ptr := base + "/" + scaffold.Itoa(i)
				if !it.Has("transport") {
					r.item(c, it, ptr, scaffold.Itoa(i), it.Line, false)
					continue
				}
				for _, t := range it.All("transport") {
					r.item(c, t, ptr+"/transport", scaffold.Itoa(i), t.Line, it.Ambiguous("transport"))
				}
			}
		}
	}
}

func (r *reader) mergeBehavior(root *parse.Node) {
	for _, v := range root.All("mergeBehavior") {
		s, ok := v.Str()
		switch s = strings.ToLower(strings.TrimSpace(s)); {
		case !ok:
			r.Shape(v, "/mergeBehavior", "string")
		case s == "merge" || s == "overwrite":
			r.merge[s] = true
		default:
			r.note("MS-901", collect.ReasonUnknownValue, "/mergeBehavior", v.Line, "a merge behaviour that is not known")
		}
	}
}

// summarise records what the whole file added up to.
func (r *reader) summarise(c *model.Context) {
	r.list(c, model.ModeModelEndpoints, r.endpoints, "hosts of model endpoints")
	r.list(c, model.ModeDataDestinations, r.destinations, "hosts or paths that receive data")
	r.list(c, model.ModeMergeBehavior, r.merge, "merge behaviours")
	if hosts := slices.Sorted(maps.Keys(r.providers)); len(hosts) > 0 {
		more := ""
		if len(hosts) > maxProviders {
			more = fmt.Sprintf(" and %d more", len(hosts)-maxProviders)
			hosts = hosts[:maxProviders]
		}
		r.Limits("context providers send requests to " + strings.Join(hosts, ", ") + more)
	}
	if r.used > 0 {
		r.note("MS-900", collect.ReasonElsewhere, "", 0,
			fmt.Sprintf("%d blocks are used by reference: what they add is defined on the hub or in another file and is not read", r.used))
	}
}

// list records a mode that holds one value per line.
func (r *reader) list(c *model.Context, mode string, set map[string]bool, what string) {
	if len(set) == 0 {
		return
	}
	l := slices.Sorted(maps.Keys(set))
	if len(l) > maxHosts {
		r.note("MS-900", collect.ReasonLimits, "", 0, fmt.Sprintf("%d %s were not recorded", len(l)-maxHosts, what))
		l = l[:maxHosts]
	}
	r.Mode(c, r.Scope(), mode, strings.Join(l, "\n"))
}
