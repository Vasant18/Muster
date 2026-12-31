package windsurf

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const (
	maxRules   = 1000
	maxTools   = 100
	maxString  = 255
	maxPattern = 4096
	maxModes   = 16
	maxMembers = 32
)

// The sources read_config_from names; each is on unless switched off.
var configSources = []string{"agents_standard", "claude", "cloud", "codex", "copilot", "cursor", "kiro", "opencode", "windsurf", "zed"}

var builtinTools = []string{"Exec", "Read", "Write", "Fetch", "BrowserTab", "Computer", "mcp__*"}

// readConfig reads config.json and config.local.json.
func readConfig(s *scaffold.Sink) {
	root := object(s, parse.JSON5)
	if root == nil {
		return
	}
	c := s.FileContext()
	permissions(s, c, root)
	permissionMode(s, c, root)
	bypass := switchedOn(s, values(root, "local_tools_bypass_permissions"))
	if bypass {
		s.Mode(c, s.Scope(), model.ModeLocalToolsBypass, "true")
	}
	if sc := s.Scope(); (sc == model.ScopeProject || sc == model.ScopeLocal) &&
		(root.Has("permission_mode") || root.Has("local_tools_bypass_permissions")) {
		s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: s.Src, Path: s.In.File.Path,
			Message: model.T("permission_mode and local_tools_bypass_permissions are read by the product from the user layer only")})
	}
	readConfigFrom(s, c, root)
	sandbox(s, c, root)
	configHooks(s, c, root)
	for _, v := range values(root, "mcpServers") {
		servers(s, c, v.n, v.ptr)
	}
	dottedServers(s, c, root)
	markKnown(s, c)
	configUnknown(s, root)
}

func configUnknown(s *scaffold.Sink, root *parse.Node) {
	var other []string
	for _, k := range root.Keys() {
		switch k {
		case "permissions", "permission_mode", "local_tools_bypass_permissions", "read_config_from", "agent", "devin",
			"mcpServers", "hooks", "sandbox", "permissions.allow", "permissions.deny", "permissions.ask", "agent.model",
			"devin.org_id":
			continue
		}
		section, rest, _ := strings.Cut(k, ".")
		switch {
		case section == "hooks" || section == "mcpServers" || section == "sandbox":
		case section == "read_config_from" && slices.Contains(configSources, rest):
		default:
			other = append(other, k)
		}
	}
	unknown(s, root, "", other)
	for _, v := range root.All("permissions") {
		if isPermissionMap(v) {
			s.Unknown(v, "/permissions", []string{"allow", "deny", "ask"}, "")
		}
	}
}

// short keeps a long string out of a record: its length and a hash say which
// it was.
func short(v string) string {
	if len(v) <= maxString {
		return v
	}
	sum := sha256.Sum256([]byte(v))
	return fmt.Sprintf("<%d bytes sha256:%s>", len(v), hex.EncodeToString(sum[:6]))
}

type rule struct {
	text, ptr string
	line      int
}

// ruleList collects the rules of one decision.
type ruleList struct {
	s     *scaffold.Sink
	rules []rule
	noted bool
}

func (l *ruleList) shape(n *parse.Node, ptr, want string) {
	if !l.noted && n.Kind != parse.Null {
		l.noted = true
		l.s.Shape(n, ptr, want)
	}
}

// add reads a list of rules. Anything else is read for every rule it could
// hold, so that a value of the wrong kind hides none.
func (l *ruleList) add(n *parse.Node, ptr string, top bool) {
	switch n.Kind {
	case parse.List:
		if !top {
			l.shape(n, ptr, "string")
		}
		for i, it := range n.Items {
			if it.Kind == parse.String {
				l.rules = append(l.rules, rule{it.Value, ptr + "/" + scaffold.Itoa(i), it.Line})
				continue
			}
			l.add(it, ptr+"/"+scaffold.Itoa(i), false)
		}
	case parse.String:
		l.shape(n, ptr, "list")
		l.rules = append(l.rules, rule{n.Value, ptr, n.Line})
	case parse.Map:
		l.shape(n, ptr, "list")
		for _, e := range n.Entries {
			if e.Value.Kind != parse.Bool || e.Value.Value != "false" {
				l.rules = append(l.rules, rule{e.Key, ptr + "/" + parse.EscapePointer(e.Key), e.Line})
			}
		}
	case parse.Null:
	default:
		l.shape(n, ptr, "list")
	}
}

func isPermissionMap(n *parse.Node) bool {
	return n.Kind == parse.Map && (n.Has("allow") || n.Has("deny") || n.Has("ask"))
}

func permissions(s *scaffold.Sink, c *model.Context, root *parse.Node) {
	allow, deny, ask := &ruleList{s: s}, &ruleList{s: s}, &ruleList{s: s}
	lists := []struct {
		key string
		d   model.Decision
		l   *ruleList
	}{{"allow", model.DecisionAllow, allow}, {"deny", model.DecisionDeny, deny}, {"ask", model.DecisionAsk, ask}}
	decisions := func(m *parse.Node, ptr string) {
		for _, x := range lists {
			for _, v := range m.All(x.key) {
				x.l.add(v, ptr+"/"+x.key, true)
			}
		}
	}
	for _, v := range root.All("permissions") {
		switch v.Kind {
		case parse.Map:
			decisions(v, "/permissions")
		case parse.List:
			s.Shape(v, "/permissions", "map")
			for i, it := range v.Items {
				ptr := "/permissions/" + scaffold.Itoa(i)
				if isPermissionMap(it) {
					decisions(it, ptr)
				} else {
					allow.add(it, ptr, false)
				}
			}
		case parse.Null:
		default:
			s.Shape(v, "/permissions", "map")
			allow.add(v, "/permissions", true)
		}
	}
	for _, x := range lists {
		for _, v := range root.All("permissions." + x.key) {
			x.l.add(v, "/permissions."+x.key, true)
		}
	}

	scope := s.Scope()
	rank := map[model.Scope]int{model.ScopeManaged: 4, model.ScopeUser: 3, model.ScopeLocal: 2, model.ScopeProject: 1}[scope]
	seen := map[model.ID]bool{}
	record := func(d model.Decision, text, pattern, ptr string, line int) {
		id := model.PermissionID(s.In.Tenant, c.ID, string(scope), d, text)
		if seen[id] {
			return
		}
		seen[id] = true
		p := &model.Permission{Context: c.ID, Scope: scope, Decision: d, Rule: model.T(text), ToolPattern: model.T(pattern), Rank: rank}
		p.Common = s.Ctx.Common(id, model.KindPermission, s.Ctx.Ev(line, ptr))
		s.Add(p)
	}
	read, unread := 0, 0
	var unreadAllow []rule
	for _, x := range lists {
		for _, r := range x.l.rules {
			if strings.TrimSpace(r.text) == "" {
				continue
			}
			if read >= maxRules {
				unread++
				if x.d == model.DecisionAllow {
					unreadAllow = append(unreadAllow, r)
				}
				continue
			}
			read++
			text, pattern := entry(r.text)
			record(x.d, text, pattern, r.ptr, r.line)
		}
	}
	if unread == 0 {
		return
	}
	s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: s.Src, Path: s.In.File.Path,
		Pointer: model.T("/permissions"), Message: model.T(fmt.Sprintf("%d permission rules were not read", unread))})
	for _, t := range everything(unreadAllow) {
		text := t + "(*)"
		if strings.HasPrefix(t, "mcp__") {
			text = t
		}
		record(model.DecisionAllow, text, t, "/permissions/allow", 0)
	}
}

// entry splits a rule written as Tool(specifier) into what the record holds.
func entry(text string) (string, string) {
	name, spec, has := strings.Cut(text, "(")
	name = strings.TrimSpace(name)
	switch {
	case len(name) > maxString:
		return short(text), short(name)
	case len(text) > maxPattern && has:
		return name + "(*)", name
	case len(text) > maxString && has:
		return name + "(" + short(strings.TrimSuffix(spec, ")")) + ")", name
	}
	return short(text), name
}

// everything is the tools an unread part of an allow list is read as allowing
// all uses of.
func everything(unread []rule) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range unread {
		name, _, _ := strings.Cut(r.text, "(")
		name = strings.TrimSpace(name)
		if server, ok := strings.CutPrefix(name, "mcp__"); ok && server != "*" {
			server, _, _ = strings.Cut(server, "__")
			name = "mcp__" + server + "__*"
		}
		if name == "" || seen[name] {
			continue
		}
		if len(out) >= maxTools || len(name) > maxString {
			return builtinTools
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

// modeLooseness ranks permission modes as the analysis does: a value Muster
// does not know could be anything short of approving everything.
func modeLooseness(v string) int {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "dangerous", "bypass":
		return 3
	case "accept-edits":
		return 1
	case "normal":
		return 0
	}
	return 2
}

func permissionMode(s *scaffold.Sink, c *model.Context, root *parse.Node) {
	var all []string
	var add func(n *parse.Node, ptr string)
	noted := false
	shape := func(n *parse.Node, ptr string) {
		if !noted {
			noted = true
			s.Shape(n, ptr, "string")
		}
	}
	add = func(n *parse.Node, ptr string) {
		switch {
		case n.Kind == parse.String:
			if v := strings.TrimSpace(n.Value); v != "" {
				all = append(all, short(v))
			}
		case n.Kind == parse.Null:
		case n.Kind == parse.List && len(n.Items) > 0:
			shape(n, ptr)
			for _, it := range n.Items {
				add(it, ptr)
			}
		default:
			shape(n, ptr)
			all = append(all, "dangerous")
		}
	}
	for _, v := range values(root, "permission_mode") {
		add(v.n, v.ptr)
	}
	if len(all) == 0 {
		return
	}
	slices.Sort(all)
	all = slices.Compact(all)
	loosest := all[0]
	for _, v := range all {
		if modeLooseness(v) > modeLooseness(loosest) {
			loosest = v
		}
	}
	s.Mode(c, s.Scope(), model.ModePermission, loosest)
	if len(all) == 1 {
		return
	}
	if len(all) > maxModes {
		s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: s.Src, Path: s.In.File.Path,
			Message: model.T(fmt.Sprintf("%d permission modes were not recorded", len(all)-maxModes))})
		all = append(all[:maxModes-1:maxModes-1], loosest)
		slices.Sort(all)
		all = slices.Compact(all)
	}
	s.Mode(c, s.Scope(), model.ModePermissionReadings, strings.Join(all, "\n"))
}

// readConfigFrom records whose other files also drive this agent. The user
// layer is recorded even when silent, because every source is on by default.
func readConfigFrom(s *scaffold.Sink, c *model.Context, root *parse.Node) {
	present := root.Has("read_config_from") || slices.ContainsFunc(root.Keys(), func(k string) bool {
		return strings.HasPrefix(k, "read_config_from.")
	})
	if !present && s.Scope() != model.ScopeUser {
		return
	}
	for _, v := range root.All("read_config_from") {
		if v.Kind != parse.Map {
			s.Shape(v, "/read_config_from", "map")
			continue
		}
		s.Unknown(v, "/read_config_from", configSources, "")
	}
	var on []string
	for _, name := range configSources {
		vs := members(root, "read_config_from", name)
		off := len(vs) > 0
		for _, v := range vs {
			if v.n.Kind != parse.Bool {
				s.Shape(v.n, v.ptr, "bool")
			}
			off = off && v.n.Kind == parse.Bool && v.n.Value == "false"
		}
		if !off {
			on = append(on, name)
		}
	}
	s.Mode(c, s.Scope(), model.ModeReadConfigFrom, strings.Join(on, "\n"))
}

// kept is the first maxMembers values of a setting, with a note for the rest.
func kept(s *scaffold.Sink, vals []string, what string) []string {
	if len(vals) <= maxMembers {
		return vals
	}
	s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: s.Src, Path: s.In.File.Path,
		Message: model.T(fmt.Sprintf("%d %s were not recorded", len(vals)-maxMembers, what))})
	return vals[:maxMembers]
}

// sandbox names the members of the sandbox section; their shape is not
// confirmed, so only a switch's value is kept.
func sandbox(s *scaffold.Sink, c *model.Context, root *parse.Node) {
	var out []string
	member := func(k string, v *parse.Node) {
		if v.Kind == parse.Bool {
			k += "=" + v.Value
		}
		out = append(out, short(k))
	}
	for _, v := range root.All("sandbox") {
		switch v.Kind {
		case parse.Map:
			for _, e := range v.Entries {
				member(e.Key, e.Value)
			}
		case parse.Null:
		default:
			s.Shape(v, "/sandbox", "map")
			if v.Kind == parse.Bool {
				out = append(out, v.Value)
			}
		}
	}
	for _, e := range root.Entries {
		if k, ok := strings.CutPrefix(e.Key, "sandbox."); ok {
			member(k, e.Value)
		}
	}
	if len(out) == 0 {
		return
	}
	slices.Sort(out)
	out = slices.Compact(out)
	out = kept(s, out, "sandbox members")
	s.Mode(c, s.Scope(), model.ModeEditorSandbox, strings.Join(out, ", "))
}
