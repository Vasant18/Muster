// Package services reads the files that keep an agent running: systemd units,
// launchd property lists and compose files. They are read as text; a file that
// runs no known agent gives only its Source.
package services

import (
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// The allowlist kinds the collector reads.
const (
	KindSystemd = "services/systemd"
	KindLaunchd = "services/launchd"
	KindCompose = "services/compose"
)

const (
	name    = "services"
	version = "1"

	maxAgents   = 100
	maxVars     = 500
	maxCommands = 5000
	maxWords    = 500
	maxSecrets  = 500
	maxDelegate = 4

	reasonAgents   = "agents"
	reasonVars     = "variables"
	reasonCommands = "commands"
	reasonWords    = "words"
	reasonSecrets  = "secrets"
	reasonShells   = "shells"
)

// Collector reads service files.
type Collector struct{}

func (Collector) Name() string    { return name }
func (Collector) Version() string { return version }

func (Collector) Claims(f collect.File) bool {
	return f.Kind == KindSystemd || f.Kind == KindLaunchd || f.Kind == KindCompose
}

func (Collector) Collect(in collect.Input) collect.Result {
	f := &file{in: in, src: collect.SourceID(in), agents: map[model.ID]*service{}, seen: map[model.ID]bool{},
		dropped: map[model.ID]bool{}, over: map[string]int{}}
	switch {
	case in.File.Metadata || in.Text == nil:
	case in.File.Kind == KindCompose:
		f.compose()
	case len(in.Text) > parse.DefaultConfigBytes:
		f.refuse("MS-902", parse.RefuseTooLarge, 0)
	case in.File.Kind == KindSystemd:
		f.systemd()
	default:
		f.launchd()
	}
	return f.result()
}

type file struct {
	in      collect.Input
	src     model.ID
	format  parse.Format
	tree    *parse.Tree
	refused bool

	res     collect.Result
	agents  map[model.ID]*service
	seen    map[model.ID]bool
	dropped map[model.ID]bool
	over    map[string]int // items past a cap, by reason
}

// service is one agent a file runs.
type service struct {
	agent *model.Agent
	ctx   mcpconf.Ctx
	scope model.Scope
	at    string // "@<context>" for a project's service
}

// envVar is one variable a service sets; set is false when its value comes
// from the machine's environment.
type envVar struct {
	name, value string
	set         bool
	ptr         string
	line        int
}

func (f *file) note(rule, reason string, line int, ptr, msg string) {
	f.res.Notes = append(f.res.Notes, model.Note{Rule: rule, Reason: reason, Source: f.src, Path: f.in.File.Path,
		Line: line, Pointer: model.T(ptr), Message: model.T(msg)})
}

func (f *file) refuse(rule, reason string, line int) {
	f.note(rule, reason, line, "", "")
	f.refused = true
}

func (f *file) shape(line int, ptr, want string) {
	f.res.Notes = append(f.res.Notes, collect.ShapeNote(f.in, ptr, line, want))
}

func (f *file) add(r model.Record) {
	if !f.seen[r.RecordID()] {
		f.seen[r.RecordID()] = true
		f.res.Records = append(f.res.Records, r)
	}
}

// service gives the agent for one tool under root, making it on first sight.
// It is nil past the cap.
func (f *file) service(h hit, label, root, osUser, project string) *service {
	in := f.in
	user := in.File.User.Raw()
	id := model.AgentID(in.Tenant, in.Host, h.tool, user, root)
	if s := f.agents[id]; s != nil {
		return s
	}
	if len(f.agents) >= maxAgents {
		f.dropped[id] = true
		return nil
	}
	if osUser == "" {
		osUser = user
	}
	a := &model.Agent{Name: model.T(label), AgentKind: h.kind, Tool: h.tool, Host: in.Host, OSUser: model.T(osUser),
		Modes: map[string]model.Text{}}
	ev := []model.Evidence{{Source: f.src, Path: in.File.Path}}
	a.Common = model.Common{ID: id, Kind: model.KindAgent, Tenant: in.Tenant, Confidence: model.Declared, Evidence: ev}
	c := &model.Context{Agent: id, Project: model.T(project)}
	c.Common = model.Common{ID: model.ContextID(in.Tenant, id, project), Kind: model.KindContext, Tenant: in.Tenant,
		Confidence: model.Declared, Evidence: ev}
	a.Contexts = []model.ID{c.ID}
	s := &service{agent: a, scope: model.ScopeUser,
		ctx: mcpconf.Ctx{Tenant: in.Tenant, Agent: id, Source: f.src, Path: in.File.Path, Catalog: in.Catalog}}
	if project != "" {
		s.scope, s.at = model.ScopeProject, "@"+string(c.ID)
	}
	f.agents[id] = s
	f.add(a)
	f.add(c)
	return s
}

// flags records what the command line's switches allow.
func (f *file) flags(s *service, args []string, line int, ptr string) {
	m, unknown := modesOf(s.agent.Tool, args)
	for k, v := range m {
		key := string(s.scope) + "." + k + s.at
		if old, ok := s.agent.Modes[key]; !ok || risk(k, v) > risk(k, old.Raw()) {
			s.agent.Modes[key] = model.T(v)
		}
	}
	if unknown {
		f.note("MS-901", collect.ReasonUnknownValue, line, ptr, "a permission switch holds a value that is not known")
	}
}

func (f *file) capVars(vars []envVar) []envVar {
	if n := len(vars) - maxVars; n > 0 {
		f.over[reasonVars] += n
		return vars[:maxVars]
	}
	return vars
}

// env records the secrets a service is given in its environment.
func (f *file) env(s *service, vars []envVar) {
	for _, v := range vars {
		val, p := mcpconf.Classify(v.name, v.value)
		if !v.set && mcpconf.SecretKey(v.name) {
			val = mcpconf.Reference
		}
		place := model.PlaceEnvLiteral
		switch val {
		case mcpconf.NotSecret:
			continue
		case mcpconf.Reference:
			place = model.PlaceEnvReference
		}
		f.add(mcpconf.Cred(s.ctx, place, v.ptr, v.name, p, v.line))
	}
}

// sweep turns every placeholder under n that no variable claimed into a
// credential of the service.
func (f *file) sweep(s *service, base string, n *parse.Node) {
	left := maxSecrets
	add := func(cr *model.Credential) {
		if left--; left < 0 {
			f.over[reasonSecrets]++
			return
		}
		f.add(cr)
	}
	covered := map[string]bool{}
	for _, r := range f.res.Records {
		if cr, ok := r.(*model.Credential); ok && cr.Agent == s.agent.ID {
			for _, e := range cr.Evidence {
				covered[e.Pointer.Raw()] = true
			}
		}
	}
	n.Walk(func(ptr string, n *parse.Node) bool {
		ptr = base + ptr
		for _, cr := range mcpconf.KeyCreds(s.ctx, ptr, n) {
			add(cr)
		}
		if n.Kind == parse.String && !covered[ptr] {
			if p, ok := mcpconf.FindPlaceholder(n.Value); ok {
				key := ptr[strings.LastIndexByte(ptr, '/')+1:]
				add(mcpconf.Cred(s.ctx, model.PlaceConfigLiteral, ptr, key, p, n.Line))
			}
		}
		return true
	})
}

func (f *file) result() collect.Result {
	if n := len(f.dropped); n > 0 {
		f.over[reasonAgents] = n
	}
	for _, c := range []struct{ reason, what string }{
		{reasonAgents, "agents"}, {reasonVars, "environment variables"},
		{reasonCommands, "commands"}, {reasonWords, "words of long commands"},
		{reasonSecrets, "secrets in settings"}, {reasonShells, "shells inside shells"},
	} {
		if n := f.over[c.reason]; n > 0 {
			f.note("MS-900", c.reason, 0, "", strconv.Itoa(n)+" "+c.what+" past the limit were not read")
		}
	}
	f.res.Records = append(f.res.Records, collect.Source(f.in, name, version, f.format, f.tree, f.refused))
	return f.res
}
