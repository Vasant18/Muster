package goose

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const maxExtensions = 500

var known = []string{"GOOSE_MODE", "GOOSE_PROVIDER", "GOOSE_MODEL", "GOOSE_MAX_TURNS", "GOOSE_SEARCH_PATHS", "GOOSE_RECIPE_GITHUB_REPO",
	"SECURITY_PROMPT_ENABLED", "SECURITY_PROMPT_CLASSIFIER_ENDPOINT", "SECURITY_PROMPT_CLASSIFIER_TOKEN", "SECURITY_PROMPT_THRESHOLD",
	"GOOSE_TELEMETRY_ENABLED", "extensions", "slash_commands"}

func (r reader) config() {
	root := r.Parse(parse.YAML)
	if r.Refused {
		return
	}
	c := r.FileContext()
	if root == nil {
		root = &parse.Node{Kind: parse.Map}
	}
	r.mode(c, root)
	r.extensions(c, root)
	r.settings(c, root)
	r.recipes(root)
	if root.Kind == parse.Map {
		named := &parse.Node{Kind: parse.Map, Line: root.Line}
		for _, e := range root.Entries {
			if e.Key != "extensions" && mcpconf.SecretKey(e.Key) {
				named.Entries = append(named.Entries, e)
			}
		}
		r.add(mcpconf.MapCreds(r.Ctx, named, "", model.PlaceConfigLiteral, model.PlaceEnvReference))
	}
	r.Unknown(root, "", known, "")
}

func (r reader) add(cs []*model.Credential) {
	for _, c := range cs {
		r.Add(c)
	}
}

// looseness ranks what GOOSE_MODE can say; a value Goose does not know starts
// it in auto.
func looseness(v string) int {
	switch v {
	case "auto":
		return 3
	case "smart_approve":
		return 1
	case "approve":
		return 0
	}
	return 2
}

// mode records the loosest reading of GOOSE_MODE, auto when nothing says.
func (r reader) mode(c *model.Context, root *parse.Node) {
	best, written := "", false
	take := func(v string) {
		if best == "" || looseness(v) > looseness(best) {
			best = v
		}
	}
	for _, v := range root.All("GOOSE_MODE") {
		if v.Kind == parse.Null {
			take("auto")
			continue
		}
		written = true
		s, ok := v.Str()
		switch {
		case !ok:
			r.Shape(v, "/GOOSE_MODE", "string")
			s = "auto"
		case s == "chat":
			s = "approve"
		case s == "":
			s = "auto"
		case looseness(s) == 2:
			r.note("MS-901", collect.ReasonUnknownValue, "/GOOSE_MODE", v.Line, "a mode that is not known, read as auto")
			// Cleaning a value must not turn it into one Goose reads.
			if s = oneLine(s); slices.Contains([]string{"", "auto", "approve", "smart_approve", "chat"}, s) {
				s = "unknown"
			}
		}
		take(s)
	}
	if best == "" {
		best = "auto"
	}
	r.Mode(c, r.Scope(), model.ModePermission, best)
	if !written {
		r.Mode(c, r.Scope(), model.ModePermissionSource, "default")
	}
}

// texts gives every string value of a root key, noting the others.
func (r reader) texts(root *parse.Node, key string) []string {
	var out []string
	for _, v := range root.All(key) {
		s, ok := v.Str()
		if !ok {
			r.Shape(v, "/"+key, "string")
			continue
		}
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (r reader) settings(c *model.Context, root *parse.Node) {
	var provider []string
	for _, key := range []string{"GOOSE_PROVIDER", "GOOSE_MODEL"} {
		for _, s := range r.texts(root, key) {
			provider = append(provider, oneLine(s))
		}
	}
	r.list(c, model.ModeModelProvider, provider)

	var repos []string
	for _, s := range r.texts(root, "GOOSE_RECIPE_GITHUB_REPO") {
		// "owner/name" is on github.com; a URL or git@host:path names its host.
		host := "github.com"
		if strings.Contains(s, "://") || strings.Contains(s, "@") {
			host = mcpconf.SplitURL(s).Host
		}
		if host != "" {
			repos = append(repos, oneLine(host))
		}
	}
	r.list(c, model.ModeRecipeRepository, repos)

	var hosts []string
	for _, s := range r.texts(root, "SECURITY_PROMPT_CLASSIFIER_ENDPOINT") {
		if host := mcpconf.SplitURL(s).Host; host != "" {
			hosts = append(hosts, oneLine(host))
		}
	}
	r.list(c, model.ModeModelEndpoints, hosts)

	for _, v := range root.All("SECURITY_PROMPT_ENABLED") {
		switch on, ok := v.Truth(); {
		case v.Kind == parse.Null:
		case !ok:
			r.Shape(v, "/SECURITY_PROMPT_ENABLED", "bool")
		case !on:
			r.Mode(c, r.Scope(), model.ModeSecurityPrompt, "off")
		}
	}
}

// recipes records every recipe_path as a reference; no recipe is opened.
func (r reader) recipes(root *parse.Node) {
	root.Walk(func(ptr string, n *parse.Node) bool {
		if n.Kind == parse.Map {
			for _, e := range n.Entries {
				if e.Key == "recipe_path" {
					r.Add(mcpconf.Cred(r.Ctx, model.PlaceReference, ptr+"/recipe_path", "recipe_path", mcpconf.Placeholder{}, e.Line))
				}
			}
		}
		return true
	})
}

func (r reader) extensions(c *model.Context, root *parse.Node) {
	read, unread := 0, 0
	one := func(n *parse.Node, ptr, fallback string, line int, ambiguous bool) {
		if read >= maxExtensions {
			unread++
			return
		}
		read++
		r.extension(c, n, ptr, fallback, line, ambiguous)
	}
	const base = "/extensions"
	for _, v := range root.All("extensions") {
		switch v.Kind {
		case parse.Map:
			seen := map[string]int{}
			for _, e := range v.Entries {
				seen[e.Key]++
			}
			for _, e := range v.Entries {
				one(e.Value, base+"/"+parse.EscapePointer(e.Key), e.Key, e.Line, seen[e.Key] > 1)
			}
		case parse.List:
			r.Shape(v, base, "map")
			for i, it := range v.Items {
				one(it, base+"/"+scaffold.Itoa(i), scaffold.Itoa(i), it.Line, false)
			}
		default:
			r.Shape(v, base, "map")
		}
	}
	r.unread(base, unread, "extensions")
}

// extensionTypes are the types Goose reads.
var extensionTypes = []string{"stdio", "streamable_http", "builtin", "platform"}

// extension records one entry, which writes cmd, uri and envs where other
// tools write command, url and env.
func (r reader) extension(c *model.Context, n *parse.Node, ptr, fallback string, line int, ambiguous bool) {
	if n.Kind != parse.Map {
		r.Shape(n, ptr, "map")
		return
	}
	name := fallback
	for _, v := range n.All("name") {
		s, ok := v.Str()
		if !ok {
			r.Shape(v, ptr+"/name", "string")
		} else if strings.TrimSpace(s) != "" {
			name = s
		}
	}
	read := &parse.Node{Kind: parse.Map, Line: n.Line}
	renamed := map[string]string{"cmd": "command", "uri": "url"}
	for _, e := range n.Entries {
		if to, ok := renamed[e.Key]; ok {
			e.Key = to
		}
		read.Entries = append(read.Entries, e)
	}
	es, notes := mcpconf.ReadOne(r.Ctx, mcpconf.Short(name), read, ptr, line)
	// Put the pointers back on the names the file uses.
	back := func(p model.Text) model.Text {
		s := p.Raw()
		for from, to := range renamed {
			if s == ptr+"/"+to && n.Has(from) {
				return model.T(ptr + "/" + from)
			}
		}
		return p
	}
	for _, x := range notes {
		x.Pointer = back(x.Pointer)
		r.Note(x)
	}

	kind, other, sse := false, false, false
	for _, v := range n.All("type") {
		s, ok := v.Str()
		switch s = strings.ToLower(strings.TrimSpace(s)); {
		case !ok:
			r.Shape(v, ptr+"/type", "string")
		case s == "sse":
			sse = true
			r.note("MS-901", collect.ReasonUnknownValue, ptr+"/type", v.Line, "an sse server, which Goose does not support")
		case !slices.Contains(extensionTypes, s):
			other = true
			r.note("MS-901", collect.ReasonUnknownValue, ptr+"/type", v.Line, "an extension type that is not known")
		case s == "builtin" || s == "platform":
			kind = true
		}
	}
	bundled := kind
	for _, v := range n.All("bundled") {
		on, ok := v.Truth()
		if !ok && v.Kind != parse.Null {
			r.Shape(v, ptr+"/bundled", "bool")
		}
		bundled = bundled || on
	}
	// An entry that says what it runs or calls is judged by that.
	bundled = bundled && !read.Has("command") && !read.Has("url") && !n.Has("serverUrl") && !n.Has("httpUrl")

	enabled := n.All("enabled")
	off := len(enabled) > 0
	for _, v := range enabled {
		on, ok := v.Truth()
		if !ok && v.Kind != parse.Null {
			r.Shape(v, ptr+"/enabled", "bool")
		}
		off = off && ok && !on
	}

	for i := range es {
		e := &es[i]
		e.Disabled = off
		s := e.Server
		s.Ambiguous = s.Ambiguous || ambiguous || n.Ambiguous("enabled") || n.Ambiguous("envs") || n.Ambiguous("cmd") || n.Ambiguous("uri")
		if bundled {
			s.Package, s.Pin = model.T("bundled"), model.PinNotApplicable
		}
		if e.URL != "" {
			switch {
			case other:
				r.Ctx.SetTransport(*e, model.TransportUnknown)
			case sse:
				r.Ctx.SetTransport(*e, model.TransportSSE)
			}
		}
		for _, cr := range e.Creds {
			for j := range cr.Evidence {
				cr.Evidence[j].Pointer = back(cr.Evidence[j].Pointer)
			}
		}
	}
	r.AddServers(c, es, func(e mcpconf.Entry) bool { return !e.Disabled })
	for _, v := range n.All("envs") {
		if v.Kind != parse.Map {
			r.Shape(v, ptr+"/envs", "map")
			continue
		}
		r.add(mcpconf.MapCreds(r.Ctx, v, ptr+"/envs", model.PlaceEnvLiteral, model.PlaceEnvReference))
	}
	for _, v := range n.All("env_keys") {
		r.envKeys(v, ptr+"/env_keys")
	}
}

// envKeys records the names whose values Goose fetches from its secrets store.
func (r reader) envKeys(v *parse.Node, ptr string) {
	name := func(s, at string, line int) {
		if strings.TrimSpace(s) == "" {
			return
		}
		place := model.PlaceEnvReference
		p, literal := mcpconf.FindPlaceholder(s)
		if literal {
			place = model.PlaceConfigLiteral
		}
		r.Add(mcpconf.Cred(r.Ctx, place, at, oneLine(s), p, line))
	}
	switch v.Kind {
	case parse.List:
		for i, it := range v.Items {
			at := ptr + "/" + scaffold.Itoa(i)
			if s, ok := it.Str(); ok {
				name(s, at, it.Line)
			} else {
				r.Shape(it, at, "string")
			}
		}
	case parse.String:
		r.Shape(v, ptr, "list")
		name(v.Value, ptr, v.Line)
	case parse.Map:
		r.Shape(v, ptr, "list")
		for _, e := range v.Entries {
			name(e.Key, ptr+"/"+parse.EscapePointer(e.Key), e.Line)
		}
	default:
		r.Shape(v, ptr, "list")
	}
}
