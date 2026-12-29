// Package gemini reads the Gemini CLI's files: the settings file of a user or
// a project (approval mode, tool rules, MCP servers and the lists that filter
// them) and the metadata of its credential files.
package gemini

import (
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const (
	// Name is the collector and tool name.
	Name    = "gemini"
	version = "1"

	// KindSettings is settings.json, the user's or a project's.
	KindSettings = "gemini/settings"
	// KindCredentials is a credential file, of which only the metadata travels.
	KindCredentials = "gemini/credentials"

	// maxRules bounds the tool rules one file makes.
	maxRules = 1000
)

var topKeys = []string{"mcpServers", "mcp", "tools", "general", "security", "context", "model", "ui", "privacy",
	"telemetry", "advanced", "experimental", "hooks", "hooksConfig", "extensions", "output", "ide", "billing",
	"skills", "agents", "admin", "$schema", "theme", "selectedAuthType", "sandbox", "coreTools", "excludeTools",
	"allowedTools", "autoAccept", "allowMCPServers", "excludeMCPServers", "contextFileName", "approvalMode",
	"usageStatisticsEnabled", "checkpointing", "hideTips", "showMemoryUsage", "preferredEditor", "vimMode"}

// Collector reads Gemini CLI files.
type Collector struct{}

// Name implements collect.Collector.
func (Collector) Name() string { return Name }

// Version implements collect.Collector.
func (Collector) Version() string { return version }

// Claims implements collect.Collector.
func (Collector) Claims(f collect.File) bool {
	return f.Kind == KindSettings || f.Kind == KindCredentials
}

// Collect implements collect.Collector.
func (Collector) Collect(in collect.Input) collect.Result {
	s := scaffold.New(in, Name, "Gemini CLI", model.CodingAgent, "user")
	if in.File.Kind == KindCredentials {
		s.CredentialFile()
		return s.Result()
	}
	root := s.Parse(parse.JSONC)
	if root == nil {
		return s.Result()
	}
	r := reader{s: s, c: s.FileContext(), scope: s.Scope()}
	s.Unknown(root, "", topKeys, "")
	r.approval(root)
	r.toolRules(root)
	r.servers(root)
	r.limits()
	return s.Result()
}

type reader struct {
	s     *scaffold.Sink
	c     *model.Context
	scope model.Scope
}

func (r reader) unknownValue(n *parse.Node, ptr, msg string) {
	r.s.Note(model.Note{Reason: collect.ReasonUnknownValue, Source: r.s.Src, Path: r.s.In.File.Path,
		Line: n.Line, Pointer: model.T(ptr), Message: model.T(msg)})
}

// sections returns the maps under key, noting a value of another kind.
func (r reader) sections(root *parse.Node, key string) []*parse.Node {
	var out []*parse.Node
	for _, n := range root.All(key) {
		if n.Kind == parse.Map {
			out = append(out, n)
		} else {
			r.s.Shape(n, "/"+key, "map")
		}
	}
	return out
}

// approvalRank orders the readings of the approval mode by what they let run
// unasked.
var approvalRank = map[string]int{"plan": 0, "default": 1, "auto_edit": 2, "yolo": 3}

// approval records the approval mode. The documentation lists default,
// auto_edit and plan for the file; any other value, or one of another kind,
// is read as the loosest mode.
func (r reader) approval(root *parse.Node) {
	best := ""
	take := func(n *parse.Node, ptr string) {
		if n == nil || n.Kind == parse.Null {
			return
		}
		v := "yolo"
		if str, ok := n.Str(); !ok {
			r.s.Shape(n, ptr, "string")
		} else if _, known := approvalRank[str]; known && str != "yolo" {
			v = str
		} else {
			r.unknownValue(n, ptr, "not an approval mode the settings file is documented to take; read as the loosest")
		}
		if best == "" || approvalRank[v] > approvalRank[best] {
			best = v
		}
	}
	for _, n := range root.All("approvalMode") {
		take(n, "/approvalMode")
	}
	for _, g := range r.sections(root, "general") {
		for _, n := range g.All("defaultApprovalMode") {
			take(n, "/general/defaultApprovalMode")
		}
	}
	if best != "" {
		r.s.Mode(r.c, r.scope, model.ModePermission, best)
	}
}

// toolAliases are the class names the tool rules accept beside the tool names.
var toolAliases = map[string]string{
	"ReadFileTool": "read_file", "WriteFileTool": "write_file", "EditTool": "replace", "ShellTool": "run_shell_command",
	"WebFetchTool": "web_fetch", "WebSearchTool": "google_web_search", "GlobTool": "glob",
	"GrepTool": "search_file_content", "LSTool": "list_directory", "ReadManyFilesTool": "read_many_files",
}

// canonical writes a rule with the tool's catalogue name, so that a rule
// written with a class name judges the same tool.
func canonical(rule string) (text, tool string) {
	rule = strings.TrimSpace(rule)
	head, rest := rule, ""
	if i := strings.IndexByte(rule, '('); i >= 0 {
		head, rest = strings.TrimSpace(rule[:i]), rule[i:]
	}
	if a, ok := toolAliases[head]; ok {
		head = a
	}
	return head + rest, head
}

// toolRules reads the tools that skip confirmation and the tools that are
// turned off. A list that cannot be read in full allows every tool.
func (r reader) toolRules(root *parse.Node) {
	var allowed, excluded, core []ruleList
	for _, n := range root.All("allowedTools") {
		allowed = append(allowed, ruleList{n, "/allowedTools"})
	}
	for _, n := range root.All("excludeTools") {
		excluded = append(excluded, ruleList{n, "/excludeTools"})
	}
	for _, n := range root.All("coreTools") {
		core = append(core, ruleList{n, "coreTools"})
	}
	for _, t := range r.sections(root, "tools") {
		for _, n := range t.All("allowed") {
			allowed = append(allowed, ruleList{n, "/tools/allowed"})
		}
		for _, n := range t.All("exclude") {
			excluded = append(excluded, ruleList{n, "/tools/exclude"})
		}
		for _, n := range t.All("core") {
			core = append(core, ruleList{n, "tools.core"})
		}
	}
	count := 0
	for _, l := range allowed {
		r.rules(l, model.DecisionAllow, &count, true)
	}
	for _, l := range excluded {
		r.rules(l, model.DecisionDeny, &count, false)
	}
	for _, l := range core {
		if l.node.Kind != parse.Null {
			r.s.Limits(l.ptr + " limits the built-in tools to a list; Muster reads it as no limit")
			break
		}
	}
}

type ruleList struct {
	node *parse.Node
	ptr  string
}

func (r reader) rules(l ruleList, d model.Decision, count *int, loosens bool) {
	if l.node.Kind == parse.Null {
		return
	}
	everything := func(n *parse.Node, ptr string) {
		if loosens {
			r.rule(n, ptr, d, "*", count)
		}
	}
	if l.node.Kind != parse.List {
		r.s.Shape(l.node, l.ptr, "list")
		everything(l.node, l.ptr)
		return
	}
	skipped := 0
	for i, it := range l.node.Items {
		ptr := l.ptr + "/" + strconv.Itoa(i)
		str, ok := it.Str()
		if !ok {
			r.s.Shape(it, ptr, "string")
			everything(it, ptr)
			continue
		}
		if *count >= maxRules {
			skipped++
			continue
		}
		r.rule(it, ptr, d, str, count)
	}
	if skipped > 0 {
		r.s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: r.s.Src, Path: r.s.In.File.Path,
			Line: l.node.Line, Pointer: model.T(l.ptr), Message: model.T(strconv.Itoa(skipped) + " tool rules past the limit were not read")})
		everything(l.node, l.ptr)
	}
}

func (r reader) rule(n *parse.Node, ptr string, d model.Decision, written string, count *int) {
	text, tool := canonical(written)
	*count++
	p := &model.Permission{Context: r.c.ID, Scope: r.scope, Decision: d, Rule: model.T(text), ToolPattern: model.T(tool)}
	p.Common = r.s.Ctx.Common(model.PermissionID(r.s.In.Tenant, r.c.ID, r.s.In.File.Path.Raw(), d, text),
		model.KindPermission, r.s.Ctx.Ev(n.Line, ptr))
	r.s.Add(p)
}

// names reads a list of server or tool names. ok is false when the value, or
// an item of it, is not readable.
func (r reader) names(n *parse.Node, ptr string, note func(*parse.Node, string, string)) (out []string, ok bool) {
	if n == nil || n.Kind == parse.Null {
		return nil, true
	}
	if n.Kind != parse.List {
		note(n, ptr, "list")
		return nil, false
	}
	ok = true
	for i, it := range n.Items {
		if v, isStr := it.Str(); isStr {
			out = append(out, v)
		} else {
			note(it, ptr+"/"+strconv.Itoa(i), "string")
			ok = false
		}
	}
	return out, ok
}

// filter is the pair of lists that choose which servers connect.
type filter struct {
	allow, deny map[string]bool
	hasAllow    bool
	known       bool
}

func (f filter) on(name string) bool { return !f.deny[name] && (!f.hasAllow || f.allow[name]) }

// filters reads the server allow and exclude lists. A list that cannot be read
// in full is not applied and the state is not known. Allow lists of several
// readings add up; an exclusion stands only when every reading has it.
func (r reader) filters(root *parse.Node) filter {
	f := filter{allow: map[string]bool{}, deny: map[string]bool{}, known: true}
	var allows, denies [][]string
	read := func(n *parse.Node, ptr string, into *[][]string) {
		if n == nil || n.Kind == parse.Null {
			return
		}
		if l, ok := r.names(n, ptr, r.s.Shape); ok {
			*into = append(*into, l)
		} else {
			f.known = false
		}
	}
	for _, n := range root.All("allowMCPServers") {
		read(n, "/allowMCPServers", &allows)
	}
	for _, n := range root.All("excludeMCPServers") {
		read(n, "/excludeMCPServers", &denies)
	}
	for _, n := range root.All("mcp") {
		f.known = f.known && (n.Kind == parse.Map || n.Kind == parse.Null)
	}
	for _, m := range r.sections(root, "mcp") {
		for _, n := range m.All("allowed") {
			read(n, "/mcp/allowed", &allows)
		}
		for _, n := range m.All("excluded") {
			read(n, "/mcp/excluded", &denies)
		}
	}
	for _, l := range allows {
		for _, name := range l {
			f.allow[name] = true
		}
		f.hasAllow = f.hasAllow || len(l) > 0
	}
	for _, name := range intersect(denies) {
		f.deny[name] = true
	}
	return f
}

func intersect(lists [][]string) []string {
	if len(lists) == 0 {
		return nil
	}
	count := map[string]int{}
	for _, l := range lists {
		seen := map[string]bool{}
		for _, name := range l {
			if !seen[name] {
				seen[name] = true
				count[name]++
			}
		}
	}
	var out []string
	done := map[string]bool{}
	for _, name := range lists[0] {
		if count[name] == len(lists) && !done[name] {
			done[name] = true
			out = append(out, name)
		}
	}
	return out
}

func (r reader) servers(root *parse.Node) {
	f := r.filters(root)
	known := f.known
	for _, m := range root.All("mcpServers") {
		before := r.s.NoteCount()
		es := r.s.ServersAt(r.c, m, "/mcpServers", func(e mcpconf.Entry) bool { return f.on(e.Name) })
		known = known && r.s.NoteCount() == before
		r.switches(m, es)
	}
	if known {
		r.s.Mode(r.c, r.scope, model.ModeMcpState, "known")
	}
}

// switches sets what a server entry says about its tools. Entries that appear
// twice under one name take the looser reading of each switch.
func (r reader) switches(m *parse.Node, es []mcpconf.Entry) {
	nodes := map[string][]*parse.Node{}
	for _, en := range m.Entries {
		if en.Value != nil && en.Value.Kind == parse.Map {
			nodes[en.Key] = append(nodes[en.Key], en.Value)
		}
	}
	group := map[string][]mcpconf.Entry{}
	for _, e := range es {
		group[e.Name] = append(group[e.Name], e)
	}
	for _, e := range es {
		same, ok := group[e.Name]
		if !ok {
			continue
		}
		delete(group, e.Name)
		at := "/mcpServers/" + parse.EscapePointer(e.Name)
		var allow, deny [][]string
		allowOK, trust := true, false
		for _, n := range nodes[e.Name] {
			if t := n.Get("trust"); t != nil {
				if b, ok := t.Truth(); ok {
					trust = trust || b
				} else if t.Kind != parse.Null {
					r.s.Shape(t, at+"/trust", "boolean")
					trust = true
				}
			}
			inc := n.Get("includeTools")
			if l, ok := r.names(inc, at+"/includeTools", r.s.Shape); ok && inc != nil && inc.Kind != parse.Null {
				allow = append(allow, l)
			} else {
				allowOK = false
			}
			if l, ok := r.names(n.Get("excludeTools"), at+"/excludeTools", r.s.Shape); ok {
				deny = append(deny, l)
			} else {
				deny = append(deny, nil)
			}
		}
		for _, x := range same {
			x.Server.Trust = trust
			if allowOK {
				x.Server.ToolsAllow = model.Texts(union(allow)...)
			}
			x.Server.ToolsDeny = model.Texts(intersect(deny)...)
		}
	}
}

func union(lists [][]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range lists {
		for _, x := range l {
			if !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
	}
	return out
}

func (r reader) limits() {
	r.s.Limits("Gemini CLI extensions, hooks, command-line flags and servers switched off with a command are not in this file: every server it lists counts as active unless an allow or exclude list drops it")
	if r.scope == model.ScopeProject || r.scope == model.ScopeLocal {
		r.s.Limits("Gemini CLI ignores a project's settings when the folder is not trusted, which no file shows: the file was read as applied")
	}
}
