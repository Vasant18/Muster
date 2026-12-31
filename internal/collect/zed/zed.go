// Package zed reads what the Zed editor leaves on a host: its user and project
// settings (context servers, tool permissions, the sandbox, outside agents) and
// what only it knows about its instruction files. Skills in the shared folder
// are collected under another tool's kind and copied to Zed when it is shown.
package zed

import (
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/acp"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const (
	tool      = "zed"
	agentName = "Zed"
)

// The kinds of file the allowlist collects. Instructions are read by the
// instructions collector; RuleRecords adds what only Zed knows.
const (
	KindSettings     = "zed/settings"
	KindInstructions = "zed/instructions"
)

const limits = "the trust state of a worktree is not in any file, and a config folder moved with XDG_CONFIG_HOME is not read"

const projectLimits = "project settings are read as applied; whether Zed honours them depends on trust, which no file shows"

// Collector reads Zed's settings.
type Collector struct{}

func (Collector) Name() string    { return tool }
func (Collector) Version() string { return "1" }

func (Collector) Claims(f collect.File) bool { return f.Kind == KindSettings }

func (Collector) Collect(in collect.Input) collect.Result {
	r := newReader(in)
	outside := r.settings()
	r.Limits(limits)
	res := r.Result()
	r.CapCredentials(&res)
	if sc := r.Scope(); sc == model.ScopeProject || sc == model.ScopeLocal {
		res.Unproven = append([]model.ID{r.Agent.ID}, outside...)
		res.ProvenBy = map[model.ID]model.ID{}
		for _, id := range outside {
			res.ProvenBy[id] = r.Agent.ID
		}
	}
	return res
}

// RuleRecords is what an instruction file says about Zed: a user's own file
// shows it is used, a project's shows nothing.
func RuleRecords(in collect.Input) collect.Result {
	if sc := model.Scope(in.File.Scope); sc == model.ScopeProject || sc == model.ScopeLocal {
		return collect.Result{}
	}
	r := newReader(in)
	r.FileContext()
	res := r.Result()
	res.Records = slices.DeleteFunc(res.Records, func(x model.Record) bool {
		_, ok := x.(*model.Source)
		return ok
	})
	return res
}

type reader struct{ *scaffold.Sink }

func newReader(in collect.Input) reader {
	return reader{scaffold.New(in, tool, agentName, model.CodingAgent, "user")}
}

// settings reads the file and returns the IDs of the outside agents it starts.
func (r reader) settings() []model.ID {
	root := r.Parse(parse.JSON5)
	if r.Refused {
		return nil
	}
	c := r.FileContext()
	if root == nil || root.Kind != parse.Map {
		return nil
	}
	r.servers(c, root)
	r.agent(c, root)
	r.editor(c, root)
	outside := acp.Read(r.Sink, tool, root)
	r.SecretMembers(root)
	if sc := r.Scope(); (sc == model.ScopeProject || sc == model.ScopeLocal) &&
		(root.Has("agent") || root.Has("context_servers") || root.Has("agent_servers")) {
		r.Limits(projectLimits)
	}
	return outside
}

func (r reader) note(rule, reason, ptr string, line int, msg string) {
	r.Note(model.Note{Rule: rule, Reason: reason, Source: r.Src, Path: r.In.File.Path, Line: line, Pointer: model.T(ptr), Message: model.T(msg)})
}

func (r reader) unread(ptr string, n int, what string) {
	if n > 0 {
		r.note("MS-900", collect.ReasonLimits, ptr, 0, fmt.Sprintf("%d %s", n, what))
	}
}

// list records a mode that holds one value per line.
func (r reader) list(c *model.Context, mode string, values []string) {
	if len(values) == 0 {
		return
	}
	slices.Sort(values)
	r.Mode(c, r.Scope(), mode, strings.Join(slices.Compact(values), "\n"))
}

// oneLine is a value from a file made safe to put in a line of a list.
func oneLine(s string) string {
	return strings.TrimSpace(strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || c == 0x2028 || c == 0x2029 {
			return ' '
		}
		return c
	}, mcpconf.Short(s)))
}

// mapOf is the node as a map, or nil with a shape note when it is something
// else.
func (r reader) mapOf(n *parse.Node, ptr string) *parse.Node {
	if n.Kind == parse.Map {
		return n
	}
	r.Shape(n, ptr, "map")
	return nil
}
