// Package scaffold is the plumbing the single-agent collectors share (Cursor,
// VS Code, Copilot, Codex): one Agent per host, OS user and root, its
// contexts, mode settings, hooks, a sweep that turns any placeholder no field
// claimed into a credential, and the notes every collector must raise (a value
// of the wrong kind, a key it does not know, a limit). Server entries are read
// by mcpconf.
package scaffold

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// Sink collects the records of one file for one agent.
type Sink struct {
	In      collect.Input
	Src     model.ID
	Agent   *model.Agent
	Ctx     mcpconf.Ctx
	Tree    *parse.Tree
	Format  parse.Format
	Refused bool

	res   collect.Result
	ctxs  map[model.ID]*model.Context
	order []model.ID
	rules map[model.ID]bool
}

// New starts a sink for the agent identified by tool, the file's OS user and
// root ("user" for the person's own agent, or what tells two agents of one
// tool apart, such as a unit file).
func New(in collect.Input, tool, name string, kind model.AgentKind, root string) *Sink {
	return NewFor(in, in.File.User.Raw(), tool, name, kind, root)
}

// NewFor is New for an OS user other than the file's: a system file applies to
// every user.
func NewFor(in collect.Input, user, tool, name string, kind model.AgentKind, root string) *Sink {
	src := collect.SourceID(in)
	id := model.AgentID(in.Tenant, in.Host, tool, user, root)
	a := &model.Agent{Name: model.T(name), AgentKind: kind, Tool: tool, Host: in.Host, OSUser: model.T(user),
		Modes: map[string]model.Text{}}
	a.Common = model.Common{ID: id, Kind: model.KindAgent, Tenant: in.Tenant, Confidence: model.Declared,
		Evidence: []model.Evidence{{Source: src, Path: in.File.Path}}}
	return &Sink{In: in, Src: src, Agent: a, Format: parse.JSON, ctxs: map[model.ID]*model.Context{},
		Ctx: mcpconf.Ctx{Tenant: in.Tenant, Agent: id, Source: src, Path: in.File.Path, Catalog: in.Catalog}}
}

// Add adds a record to the result.
func (s *Sink) Add(r model.Record) { s.res.Records = append(s.res.Records, r) }

// Note adds a note to the result.
func (s *Sink) Note(n model.Note) { s.res.Notes = append(s.res.Notes, n) }

// NoteCount is how many notes the result has so far: a caller compares it
// before and after reading a part of the file to know whether that part was
// read cleanly.
func (s *Sink) NoteCount() int { return len(s.res.Notes) }

// Parse reads the file in the given format. A refusal is a note and nil; a
// top level that is not a map is a shape note and is still returned, so that
// nothing readable is dropped.
func (s *Sink) Parse(f parse.Format) *parse.Node {
	s.Format = f
	t, refusal := collect.TreeOf(s.In, f, parse.ConfigLimits(nil))
	if refusal != nil {
		s.Note(*refusal)
		s.Refused = true
		return nil
	}
	s.Tree = t
	if t == nil {
		return nil
	}
	s.res.Notes = append(s.res.Notes, collect.TreeNotes(s.In, t)...)
	if t.Root != nil && t.Root.Kind != parse.Map {
		s.Note(collect.ShapeNote(s.In, "", t.Root.Line, "map"))
	}
	return t.Root
}

// Context returns the context of a project ("" is the user context).
func (s *Sink) Context(project string) *model.Context {
	id := model.ContextID(s.In.Tenant, s.Agent.ID, project)
	if c := s.ctxs[id]; c != nil {
		return c
	}
	c := &model.Context{Agent: s.Agent.ID, Project: model.T(project)}
	c.Common = model.Common{ID: id, Kind: model.KindContext, Tenant: s.In.Tenant, Confidence: model.Declared,
		Evidence: []model.Evidence{{Source: s.Src, Path: s.In.File.Path}}}
	s.ctxs[id] = c
	s.order = append(s.order, id)
	if !slices.Contains(s.Agent.Contexts, id) {
		s.Agent.Contexts = append(s.Agent.Contexts, id)
	}
	return c
}

// FileContext is the context a file's scope applies to: the project's for
// project and local files, the user context otherwise.
func (s *Sink) FileContext() *model.Context {
	if sc := s.Scope(); sc == model.ScopeProject || sc == model.ScopeLocal {
		return s.Context(collect.FileProject(s.In.File, s.Agent.OSUser.Raw()))
	}
	return s.Context("")
}

// Scope is the file's scope, user when the bundle gave none the model knows.
func (s *Sink) Scope() model.Scope {
	switch sc := model.Scope(s.In.File.Scope); sc {
	case model.ScopeManaged, model.ScopeLocal, model.ScopeProject, model.ScopeUser:
		return sc
	}
	return model.ScopeUser
}

// Mode records a setting. A setting of a project context is keyed to it, so
// that it does not leak into the others; a user context's applies to the agent.
func (s *Sink) Mode(c *model.Context, scope model.Scope, name, val string) {
	key := string(scope) + "." + name
	if c != nil && !c.Project.IsZero() {
		key += "@" + string(c.ID)
	}
	s.Agent.Modes[key] = model.T(val)
}

// Shape notes a value of the wrong kind at ptr. A null is a value the tool
// treats as absent and is not noted.
func (s *Sink) Shape(n *parse.Node, ptr, want string) {
	if n == nil || n.Kind == parse.Null {
		return
	}
	s.Note(collect.ShapeNote(s.In, ptr, n.Line, want))
}

// Limits adds a note for something the tool decides that no file shows.
func (s *Sink) Limits(msg string) {
	s.Note(model.Note{Reason: collect.ReasonLimits, Source: s.Src, Path: s.In.File.Path, Message: model.T(msg)})
}

// Unknown notes the keys of m that are not in known (names only).
func (s *Sink) Unknown(m *parse.Node, ptr string, known []string, rule string) {
	if m == nil || m.Kind != parse.Map {
		return
	}
	var ks []model.Text
	for _, k := range m.Keys() {
		if !slices.Contains(known, k) {
			ks = append(ks, model.T(k))
		}
	}
	if len(ks) == 0 {
		return
	}
	s.Note(model.Note{Rule: rule, Reason: collect.ReasonUnknownKeys, Source: s.Src, Path: s.In.File.Path,
		Line: m.Line, Pointer: model.T(ptr), Keys: ks})
}

// Servers reads every value of key in root as a map of servers and adds them
// to the context, with their credentials. active says which entries the file
// shows as switched on; nil means the file does not say. The cap and shape
// notes come with them.
func (s *Sink) Servers(c *model.Context, root *parse.Node, key string, active func(mcpconf.Entry) bool) []mcpconf.Entry {
	var all []mcpconf.Entry
	for _, m := range root.All(key) {
		all = append(all, s.ServersAt(c, m, "/"+key, active)...)
	}
	return all
}

// ServersAt reads one servers map found at the JSON Pointer base.
func (s *Sink) ServersAt(c *model.Context, m *parse.Node, base string, active func(mcpconf.Entry) bool) []mcpconf.Entry {
	es, notes := mcpconf.Read(s.Ctx, m, base)
	s.res.Notes = append(s.res.Notes, notes...)
	s.AddServers(c, es, active)
	return es
}

// AddServers adds entries to a context.
func (s *Sink) AddServers(c *model.Context, es []mcpconf.Entry, active func(mcpconf.Entry) bool) {
	for _, e := range es {
		e.Server.UsedBy = append(e.Server.UsedBy, c.ID)
		s.Add(e.Server)
		for _, cr := range e.Creds {
			s.Add(cr)
		}
		if !slices.Contains(c.Servers, e.Server.ID) {
			c.Servers = append(c.Servers, e.Server.ID)
		}
		if active != nil && active(e) && !slices.Contains(c.ActiveServers, e.Server.ID) {
			c.ActiveServers = append(c.ActiveServers, e.Server.ID)
		}
	}
}

// EnvFiles records a credential for every server entry that names an env file:
// the file's content is never read here, only that one is loaded.
func (s *Sink) EnvFiles(root *parse.Node, key string) {
	for _, m := range root.All(key) {
		if m == nil || m.Kind != parse.Map {
			continue
		}
		for _, e := range m.Entries {
			if e.Value == nil || e.Value.Kind != parse.Map {
				continue
			}
			for _, f := range e.Value.All("envFile") {
				if f.Kind != parse.String || strings.TrimSpace(f.Value) == "" {
					s.Shape(f, "/"+key+"/"+parse.EscapePointer(e.Key)+"/envFile", "string")
					continue
				}
				ptr := "/" + key + "/" + parse.EscapePointer(e.Key) + "/envFile"
				s.Add(mcpconf.Cred(s.Ctx, model.PlaceFile, ptr, "envFile", mcpconf.Placeholder{}, f.Line))
			}
		}
	}
}

// Hook adds a hook record for a handler.
func (s *Sink) Hook(c *model.Context, scope model.Scope, event, matcher string, h model.Handler, text string, line int, ptr string, ambiguous bool) {
	hook := &model.Hook{Context: c.ID, Event: model.T(event), Matcher: model.T(matcher), Handler: h, Command: model.T(text),
		RunsShell: h == model.HandlerCommand, Scope: scope}
	hook.Common = s.Ctx.Common(model.HookID(s.In.Tenant, c.ID, event, matcher, h, text), model.KindHook, s.Ctx.Ev(line, ptr))
	hook.Ambiguous = ambiguous
	s.Add(hook)
}

var modePattern = regexp.MustCompile(`^0?[0-7]{3,4}$`)

// SafeMode returns a file mode only when it is plain octal digits.
func SafeMode(m string) string {
	if modePattern.MatchString(m) {
		return m
	}
	return ""
}

// CredentialFile records a credential file (its content never travels) by its
// metadata: where it is, its mode and the names of its keys.
func (s *Sink) CredentialFile() {
	f := s.In.File
	keys := make([]string, 0, len(f.JSONKeys))
	guess := ""
	for _, k := range f.JSONKeys {
		keys = append(keys, k.Raw())
		if g := mcpconf.KindGuess(k.Raw()); g != "" && guess == "" {
			guess = g
		}
	}
	cr := mcpconf.Cred(s.Ctx, model.PlaceFile, "", strings.Join(keys, ","), mcpconf.Placeholder{}, 0)
	cr.KindGuess, cr.FileMode, cr.SharedFolder = guess, SafeMode(f.Mode), f.SharedFolder
	s.Add(cr)
	s.Format = ""
}

// Result adds the agent, the contexts and the file's Source, after turning
// any placeholder that no field claimed into a credential.
func (s *Sink) Result() collect.Result {
	if s.Tree != nil && s.Tree.Root != nil {
		s.sweep(s.Tree.Root)
	}
	s.Add(s.Agent)
	for _, id := range s.order {
		s.Add(s.ctxs[id])
	}
	s.Add(collect.Source(s.In, s.Agent.Tool, "1", s.Format, s.Tree, s.Refused))
	return s.res
}

func (s *Sink) sweep(root *parse.Node) {
	covered := map[string]bool{}
	for _, r := range s.res.Records {
		if cr, ok := r.(*model.Credential); ok {
			for _, e := range cr.Evidence {
				covered[e.Pointer.Raw()] = true
			}
		}
	}
	root.Walk(func(ptr string, n *parse.Node) bool {
		for _, cr := range mcpconf.KeyCreds(s.Ctx, ptr, n) {
			s.Add(cr)
		}
		if n.Kind != parse.String || covered[ptr] {
			return true
		}
		if p, ok := mcpconf.FindPlaceholder(n.Value); ok {
			key := ptr
			if i := strings.LastIndexByte(ptr, '/'); i >= 0 {
				key = ptr[i+1:]
			}
			s.Add(mcpconf.Cred(s.Ctx, model.PlaceConfigLiteral, ptr, key, p, n.Line))
		}
		return true
	})
}

// Str is the text of a string node, "" for anything else.
func Str(n *parse.Node) string { s, _ := n.Str(); return s }

// Scalar gives a scalar's text: strings as written, bools and numbers too.
func Scalar(n *parse.Node) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.Kind {
	case parse.String, parse.Bool, parse.Number:
		return n.Value, true
	}
	return "", false
}

// Itoa writes a list index for a JSON Pointer.
func Itoa(i int) string { return strconv.Itoa(i) }
