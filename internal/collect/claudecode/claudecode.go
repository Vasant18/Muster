// Package claudecode reads Claude Code's files: settings in every scope, the
// state file with its projects, project server files, managed server files,
// skills, subagent definitions, plugins and the credential file's metadata.
//
// One Agent per host and OS user; one Context for the user scope and one per
// project. Every file adds what it says to those records, by ID; analysis
// merges them and applies precedence.
package claudecode

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const (
	// Name is the collector's name and the agent's tool.
	Name    = "claude-code"
	version = "1"
)

// File kinds this collector claims.
const (
	KindSettings    = "claude-code/settings"
	KindManagedMCP  = "claude-code/managed-mcp"
	KindState       = "claude-code/state"
	KindMCP         = "claude-code/mcp"
	KindSkill       = "claude-code/skill"
	KindAgentDef    = "claude-code/agent"
	KindPlugin      = "claude-code/plugin"
	KindCredentials = "claude-code/credentials"
)

// The files a plugin loads from its directory.
const (
	KindPluginMCP      = "claude-code/plugin-mcp"
	KindPluginHooks    = "claude-code/plugin-hooks"
	KindPluginLSP      = "claude-code/plugin-lsp"
	KindPluginMonitors = "claude-code/plugin-monitors"
	KindPluginCommand  = "claude-code/plugin-command"
	KindPluginAgent    = "claude-code/plugin-agent"
	KindPluginSkill    = "claude-code/plugin-skill"
)

var componentKinds = []string{KindPluginMCP, KindPluginHooks, KindPluginLSP, KindPluginMonitors, KindPluginCommand,
	KindPluginAgent, KindPluginSkill}

// maxUsers bounds the OS users one system file is attributed to.
const maxUsers = 500

// Collector reads Claude Code files.
type Collector struct{}

func (Collector) Name() string    { return Name }
func (Collector) Version() string { return version }

func (Collector) Claims(f collect.File) bool {
	switch f.Kind {
	case KindSettings, KindManagedMCP, KindState, KindMCP, KindSkill, KindAgentDef, KindPlugin, KindCredentials:
		return true
	}
	return slices.Contains(componentKinds, f.Kind)
}

// Collect never fails: a file it cannot read becomes a Source and a note.
func (Collector) Collect(in collect.Input) collect.Result {
	b := newBuilder(in)
	switch in.File.Kind {
	case KindSettings:
		b.settings()
	case KindManagedMCP:
		b.managedMCP()
	case KindState:
		b.state()
	case KindMCP:
		b.projectMCP()
	case KindSkill:
		b.skill()
	case KindAgentDef:
		b.agentDef()
	case KindPlugin:
		b.plugin()
	case KindCredentials:
		b.credentials()
	default:
		b.component()
	}
	return b.done()
}

// target is one agent a file speaks for.
type target struct {
	agent *model.Agent
	user  string
	c     mcpconf.Ctx
}

type builder struct {
	in      collect.Input
	src     model.ID
	res     collect.Result
	targets []*target
	agents  []*model.Agent
	ctxs    map[model.ID]*model.Context
	ctxList []model.ID
	tree    *parse.Tree
	format  parse.Format
	refused bool
	trees   map[string]*parse.Tree // related files parsed so far, by path and digest
	capSeen map[string]bool
}

func newBuilder(in collect.Input) *builder {
	b := &builder{in: in, src: collect.SourceID(in), ctxs: map[model.ID]*model.Context{}, format: parse.JSON,
		trees: map[string]*parse.Tree{}, capSeen: map[string]bool{}}
	users := []string{in.File.User.Raw()}
	scopeRoot := "user"
	if in.File.User.IsZero() {
		users = relatedUsers(in)
		if len(users) == 0 {
			// A managed file with no user's files beside it: a managed install.
			users, scopeRoot = []string{""}, in.File.Path.Raw()
		}
	}
	if len(users) > maxUsers {
		// A system file speaks for every user on the host; a host does not
		// have this many, so the rest are cut and the file says so.
		users = users[:maxUsers]
		b.res.Notes = append(b.res.Notes, model.Note{Rule: "MS-900", Reason: collect.ReasonUsers, Source: b.src,
			Path: in.File.Path})
	}
	for _, u := range users {
		id := model.AgentID(in.Tenant, in.Host, Name, u, scopeRoot)
		a := &model.Agent{Name: model.T("Claude Code"), AgentKind: model.CodingAgent, Tool: Name, Host: in.Host,
			OSUser: model.T(u), Modes: map[string]model.Text{}}
		a.Common = model.Common{ID: id, Kind: model.KindAgent, Tenant: in.Tenant, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: b.src, Path: in.File.Path}}}
		b.agents = append(b.agents, a)
		b.targets = append(b.targets, &target{agent: a, user: u,
			c: mcpconf.Ctx{Tenant: in.Tenant, Agent: id, Source: b.src, Path: in.File.Path, Catalog: in.Catalog}})
	}
	return b
}

// relatedUsers lists the OS users whose files came with a system file.
func relatedUsers(in collect.Input) []string {
	var us []string
	for _, r := range in.Related {
		if u := r.File.User.Raw(); u != "" && !slices.Contains(us, u) {
			us = append(us, u)
		}
	}
	slices.Sort(us)
	return us
}

// parseJSON reads the file as JSON (JSONC files read with the JSON5 reader).
func (b *builder) parseJSON() *parse.Node {
	t, refusal := collect.TreeOf(b.in, b.format, parse.ConfigLimits(nil))
	if refusal != nil {
		b.res.Notes = append(b.res.Notes, *refusal)
		b.refused = true
		return nil
	}
	b.tree = t
	if t == nil {
		return nil
	}
	b.res.Notes = append(b.res.Notes, collect.TreeNotes(b.in, t)...)
	if t.Root != nil && t.Root.Kind != parse.Map {
		// A file whose top level is not an object says nothing the collector can read.
		b.res.Notes = append(b.res.Notes, collect.ShapeNote(b.in, "", t.Root.Line, "map"))
	}
	return t.Root
}

// shape notes a value of the wrong kind at ptr, once however many users the
// file speaks for. A null is a value the tool treats as absent: not noted.
func (b *builder) shape(t *target, n *parse.Node, ptr, want string) {
	if n == nil || n.Kind == parse.Null || t != b.targets[0] {
		return
	}
	b.res.Notes = append(b.res.Notes, collect.ShapeNote(b.in, ptr, n.Line, want))
}

// listOfStrings reads a list of strings, noting a value that is not a list
// and each item that is not a string.
func (b *builder) listOfStrings(t *target, n *parse.Node, ptr string) []string {
	if n.Kind != parse.List {
		b.shape(t, n, ptr, "list")
		return nil
	}
	var out []string
	for i, it := range n.Items {
		if s, ok := it.Str(); ok {
			out = append(out, s)
		} else {
			b.shape(t, it, ptr+"/"+itoa(i), "string")
		}
	}
	return out
}

// ctx returns the context of a project ("" for the user context).
func (b *builder) ctx(t *target, project string) *model.Context {
	id := model.ContextID(b.in.Tenant, t.agent.ID, project)
	if c := b.ctxs[id]; c != nil {
		return c
	}
	c := &model.Context{Agent: t.agent.ID, Project: model.T(project)}
	c.Common = model.Common{ID: id, Kind: model.KindContext, Tenant: b.in.Tenant, Confidence: model.Declared,
		Evidence: []model.Evidence{{Source: b.src, Path: b.in.File.Path}}}
	b.ctxs[id] = c
	b.ctxList = append(b.ctxList, id)
	if !slices.Contains(t.agent.Contexts, id) {
		t.agent.Contexts = append(t.agent.Contexts, id)
	}
	return c
}

// fileCtx is the context a settings-like file applies to: the user context
// for user and managed files, the project's for project and local files.
func (b *builder) fileCtx(t *target) *model.Context {
	if s := b.scope(); s == model.ScopeProject || s == model.ScopeLocal {
		return b.ctx(t, b.project(t))
	}
	return b.ctx(t, "")
}

func (b *builder) project(t *target) string { return fileProject(b.in.File, t.user) }

// treeOf parses a related file once for the whole bundle of calls. A file
// that does not parse gives nil: its own collector reports why.
func (b *builder) treeOf(r collect.Input) *parse.Tree {
	k := r.File.Path.Raw() + "\x00" + r.File.SHA256
	if t, ok := b.trees[k]; ok {
		return t
	}
	t, _ := collect.TreeOf(r, parse.JSON, parse.ConfigLimits(nil))
	if t != nil && t.Root == nil {
		t = nil
	}
	b.trees[k] = t
	return t
}

func (b *builder) scope() model.Scope {
	switch s := model.Scope(b.in.File.Scope); s {
	case model.ScopeManaged, model.ScopeLocal, model.ScopeProject, model.ScopeUser:
		return s
	}
	return model.ScopeUser
}

func (b *builder) add(r model.Record) { b.res.Records = append(b.res.Records, r) }

// read reads a servers map for a target. The notes about what was capped or
// had the wrong shape are kept once per reason and place, however many users a
// system file speaks for.
func (b *builder) read(t *target, m *parse.Node, base string) []mcpconf.Entry {
	es, notes := mcpconf.Read(t.c, m, base)
	for _, n := range notes {
		if k := n.Reason + "\x00" + n.Pointer.Raw(); !b.capSeen[k] {
			b.capSeen[k] = true
			b.res.Notes = append(b.res.Notes, n)
		}
	}
	return es
}

// addServers adds the entries to a context, active unless filtered out.
func (b *builder) addServers(t *target, c *model.Context, es []mcpconf.Entry, active func(mcpconf.Entry) bool) {
	for _, e := range es {
		e.Server.UsedBy = append(e.Server.UsedBy, c.ID)
		b.add(e.Server)
		for _, cr := range e.Creds {
			b.add(cr)
		}
		if !slices.Contains(c.Servers, e.Server.ID) {
			c.Servers = append(c.Servers, e.Server.ID)
		}
		if active != nil && active(e) && !slices.Contains(c.ActiveServers, e.Server.ID) {
			c.ActiveServers = append(c.ActiveServers, e.Server.ID)
		}
	}
}

// done adds the agents, contexts and the Source, then sweeps the tree for
// placeholders no field claimed: any literal secret is a credential.
func (b *builder) done() collect.Result {
	if b.tree != nil {
		b.sweep(b.tree.Root)
	}
	for _, a := range b.agents {
		b.add(a)
	}
	for _, id := range b.ctxList {
		b.add(b.ctxs[id])
	}
	b.add(collect.Source(b.in, Name, version, b.format, b.tree, b.refused))
	return b.res
}

func (b *builder) sweep(root *parse.Node) {
	covered := map[string]bool{}
	for _, r := range b.res.Records {
		if cr, ok := r.(*model.Credential); ok {
			for _, e := range cr.Evidence {
				covered[e.Pointer.Raw()] = true
			}
		}
	}
	root.Walk(func(ptr string, n *parse.Node) bool {
		for _, t := range b.targets {
			for _, cr := range mcpconf.KeyCreds(t.c, ptr, n) {
				b.add(cr)
			}
		}
		if n.Kind != parse.String || covered[ptr] {
			return true
		}
		p, ok := mcpconf.FindPlaceholder(n.Value)
		if !ok {
			return true
		}
		key := ptr
		if i := strings.LastIndexByte(ptr, '/'); i >= 0 {
			key = ptr[i+1:]
		}
		for _, t := range b.targets {
			b.add(mcpconf.Cred(t.c, model.PlaceConfigLiteral, ptr, key, p, n.Line))
		}
		return true
	})
}

// unknownKeys notes the keys of m not in known; the names only.
func (b *builder) unknownKeys(m *parse.Node, ptr string, known []string, rule string) {
	var ks []model.Text
	for _, k := range m.Keys() {
		if !slices.Contains(known, k) {
			ks = append(ks, model.T(k))
		}
	}
	if len(ks) == 0 {
		return
	}
	b.res.Notes = append(b.res.Notes, model.Note{Rule: rule, Reason: collect.ReasonUnknownKeys, Source: b.src,
		Path: b.in.File.Path, Line: m.Line, Pointer: model.T(ptr), Keys: ks})
}

func parentDir(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return ""
}

func str(n *parse.Node) string { s, _ := n.Str(); return s }

// scalar gives a scalar's text: strings as written, bools and numbers too.
func scalar(n *parse.Node) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.Kind {
	case parse.String, parse.Bool, parse.Number:
		return n.Value, true
	}
	return "", false
}
