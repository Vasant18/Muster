// Package windsurf reads what Windsurf (now Devin Desktop) and Devin CLI leave
// on a host: MCP servers, permissions and modes, hooks, the system policy file,
// the editor's gallery settings, rules and skills.
package windsurf

import (
	"fmt"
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
	tool      = "windsurf"
	agentName = "Windsurf"
)

// The kinds of file the allowlist collects for this tool. Rules are read by the
// instructions collector; RuleRecords adds what only this tool knows.
const (
	KindMCP      = "windsurf/mcp"
	KindConfig   = "windsurf/config"
	KindHooks    = "windsurf/hooks"
	KindPolicy   = "windsurf/policy"
	KindSettings = "windsurf/settings"
	KindSkill    = "windsurf/skill"
	KindRules    = "windsurf/rules"
)

const (
	maxUsers       = 200
	maxCredentials = 5000
)

const limitsNote = "team settings and Restricted Mode are not in any file; a config folder moved with XDG_CONFIG_HOME is not read"

// Collector reads Windsurf and Devin CLI files.
type Collector struct{}

func (Collector) Name() string    { return tool }
func (Collector) Version() string { return "1" }

func (Collector) Claims(f collect.File) bool {
	switch f.Kind {
	case KindMCP, KindConfig, KindHooks, KindPolicy, KindSettings, KindSkill:
		return true
	}
	return false
}

func (Collector) Collect(in collect.Input) collect.Result { return perUser(in, read) }

// RuleRecords is what a rule or workflow file says about the agent: a user's or
// the system's file shows it is used, and a system workflow is a skill. A
// project's file shows neither.
func RuleRecords(in collect.Input) collect.Result {
	if sc := in.File.Scope; sc == string(model.ScopeProject) || sc == string(model.ScopeLocal) {
		return collect.Result{}
	}
	return perUser(in, readRule)
}

// perUser reads a system file once for each user the bundle shows, because the
// file applies to all of them.
func perUser(in collect.Input, one func(collect.Input, string) collect.Result) collect.Result {
	user := in.File.User.Raw()
	if user != "" || in.File.Scope != string(model.ScopeManaged) {
		return one(in, user)
	}
	var users []string
	for _, r := range in.Related {
		if u := r.File.User.Raw(); u != "" {
			users = append(users, u)
		}
	}
	slices.Sort(users)
	users = slices.Compact(users)
	if len(users) == 0 {
		users = []string{""}
	}
	cut := 0
	if len(users) > maxUsers {
		cut, users = len(users)-maxUsers, users[:maxUsers]
	}
	out := one(in, users[0])
	for _, u := range users[1:] {
		for _, r := range one(in, u).Records {
			if _, ok := r.(*model.Source); !ok {
				out.Records = append(out.Records, r)
			}
		}
	}
	if cut > 0 {
		out.Notes = append(out.Notes, model.Note{Rule: "MS-900", Reason: collect.ReasonUsers, Source: collect.SourceID(in),
			Path: in.File.Path, Message: model.T(fmt.Sprintf("a system file was not attributed to %d more users", cut))})
	}
	return out
}

func newSink(in collect.Input, user string) *scaffold.Sink {
	s := scaffold.NewFor(in, user, tool, agentName, model.CodingAgent, "user")
	s.Ctx.BothURLs = true
	s.Ctx.Adjust = adjust(s.Ctx)
	return s
}

func read(in collect.Input, user string) collect.Result {
	s := newSink(in, user)
	switch in.File.Kind {
	case KindMCP:
		readMCP(s)
	case KindConfig:
		readConfig(s)
	case KindHooks:
		readHooks(s)
	case KindPolicy:
		readSystem(s)
	case KindSettings:
		readSettings(s)
	case KindSkill:
		instructions.SkillInto(s)
	}
	noteBothSystemFolders(s)
	s.Limits(limitsNote)
	res := s.Result()
	capCredentials(s, &res)
	if sc := s.Scope(); sc == model.ScopeProject || sc == model.ScopeLocal {
		res.Unproven = []model.ID{s.Agent.ID}
	}
	return res
}

func capCredentials(s *scaffold.Sink, res *collect.Result) {
	n := 0
	res.Records = slices.DeleteFunc(res.Records, func(r model.Record) bool {
		if _, ok := r.(*model.Credential); !ok {
			return false
		}
		n++
		return n > maxCredentials
	})
	if n > maxCredentials {
		res.Notes = append(res.Notes, model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: s.Src, Path: s.In.File.Path,
			Message: model.T(fmt.Sprintf("%d credentials of this file were not recorded", n-maxCredentials))})
	}
}

// vendorFolder names the system folder a managed file came from.
func vendorFolder(path string) string {
	p := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	switch {
	case strings.Contains(p, "/devin/"):
		return "devin"
	case strings.Contains(p, "/windsurf/"):
		return "windsurf"
	}
	return ""
}

func noteBothSystemFolders(s *scaffold.Sink) {
	if s.Scope() != model.ScopeManaged {
		return
	}
	own := vendorFolder(s.In.File.Path.Raw())
	for _, r := range s.In.Related {
		v := vendorFolder(r.File.Path.Raw())
		if r.File.Scope == string(model.ScopeManaged) && own != "" && v != "" && v != own {
			s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: s.Src, Path: s.In.File.Path,
				Message: model.T("both the Devin and the Windsurf system folders are present; both are read")})
			return
		}
	}
}

func readRule(in collect.Input, user string) collect.Result {
	s := newSink(in, user)
	s.FileContext()
	path := strings.ReplaceAll(in.File.Path.Raw(), `\`, "/")
	if s.Scope() == model.ScopeManaged && strings.Contains(path, "/workflows/") {
		slash := strings.LastIndexByte(path, '/')
		sk := instructions.SkillFile{Name: strings.TrimSuffix(path[slash+1:], ".md"), Dir: path[:slash]}
		id := model.SkillID(in.Tenant, s.Agent.ID, path, in.File.SHA256)
		s.Add(sk.Record(s.Ctx.Common(id, model.KindSkill, s.Ctx.Ev(0, "")), in.File.SHA256, s.Agent.ID))
	}
	res := s.Result()
	res.Records = slices.DeleteFunc(res.Records, func(r model.Record) bool {
		_, ok := r.(*model.Source)
		return ok
	})
	return res
}

// found is a value and the JSON Pointer it was found at.
type found struct {
	n   *parse.Node
	ptr string
}

// members gives every value of section.key, written nested or as one dotted
// name at the top level.
func members(root *parse.Node, section, key string) []found {
	var out []found
	for _, m := range root.All(section) {
		for _, v := range m.All(key) {
			out = append(out, found{v, "/" + section + "/" + parse.EscapePointer(key)})
		}
	}
	for _, v := range root.All(section + "." + key) {
		out = append(out, found{v, "/" + parse.EscapePointer(section+"."+key)})
	}
	return out
}

// values gives every value of a top-level key.
func values(root *parse.Node, key string) []found {
	var out []found
	for _, v := range root.All(key) {
		out = append(out, found{v, "/" + parse.EscapePointer(key)})
	}
	return out
}

// object returns the top level as a map, or nil when there is none to read.
func object(s *scaffold.Sink, f parse.Format) *parse.Node {
	root := s.Parse(f)
	if root == nil || root.Kind != parse.Map {
		return nil
	}
	return root
}

// switchedOn is true when any reading turns a switch on; a value that cannot be
// read as off counts as on.
func switchedOn(s *scaffold.Sink, vs []found) bool {
	on := false
	for _, v := range vs {
		switch v.n.Kind {
		case parse.Bool:
			on = on || v.n.Value == "true"
		case parse.String, parse.Number:
			s.Shape(v.n, v.ptr, "bool")
			switch strings.ToLower(strings.TrimSpace(v.n.Value)) {
			case "true", "1", "yes", "on":
				on = true
			}
		case parse.Map, parse.List:
			s.Shape(v.n, v.ptr, "bool")
			on = true
		}
	}
	return on
}

// userContext is where a setting that belongs to the person goes.
func userContext(s *scaffold.Sink) *model.Context { return s.Context("") }

// markKnown says that which servers of the context are switched on is known.
func markKnown(s *scaffold.Sink, c *model.Context) {
	if len(c.Servers) > 0 {
		s.Mode(c, s.Scope(), model.ModeMcpState, "known")
	}
}

func active(e mcpconf.Entry) bool { return !e.Disabled }
