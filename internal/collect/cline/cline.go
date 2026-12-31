// Package cline reads what Cline and Roo Code leave on a host: MCP servers and
// their pre-approvals, the provider file, settings, hooks, plugins, skills,
// rules and Roo's custom modes.
package cline

import (
	"slices"
	"strings"
	"unicode"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const (
	clineTool = "cline"
	clineName = "Cline"
	rooTool   = "roo"
	rooName   = "Roo Code"
)

// The kinds of file the allowlist collects. Rules are read by the instructions
// collector; RuleRecords and RooRuleRecords add what only these tools know.
const (
	KindMCP       = "cline/mcp"
	KindProviders = "cline/providers"
	KindSettings  = "cline/settings"
	KindRules     = "cline/rules"
	KindSkill     = "cline/skill"
	KindHook      = "cline/hook"
	KindPlugin    = "cline/plugin"
	KindRooMCP    = "roo/mcp"
	KindRooModes  = "roo/modes"
	KindRooRules  = "roo/rules"
)

const maxApprovalKeys = 100

const clineLimits = "which tools are approved in the editor, and a config folder moved with CLINE_DIR or CLINE_DATA_DIR, are not in these files"

const rooLimits = "the approval switches are kept in the editor's storage, not in any file"

// Collector reads Cline's files.
type Collector struct{}

func (Collector) Name() string    { return clineTool }
func (Collector) Version() string { return "1" }

func (Collector) Claims(f collect.File) bool {
	switch f.Kind {
	case KindMCP, KindProviders, KindSettings, KindSkill, KindHook, KindPlugin:
		return true
	}
	return false
}

func (Collector) Collect(in collect.Input) collect.Result {
	r := newReader(in, clineTool, clineName)
	switch in.File.Kind {
	case KindMCP:
		r.mcp()
	case KindProviders:
		r.CredentialFile()
	case KindSettings:
		r.settings()
	case KindSkill:
		instructions.SkillInto(r.Sink)
	case KindHook:
		r.hook()
	case KindPlugin:
		r.plugin()
	}
	return r.finish(clineLimits)
}

// RooCollector reads Roo Code's files.
type RooCollector struct{}

func (RooCollector) Name() string    { return rooTool }
func (RooCollector) Version() string { return "1" }

func (RooCollector) Claims(f collect.File) bool {
	return f.Kind == KindRooMCP || f.Kind == KindRooModes
}

func (RooCollector) Collect(in collect.Input) collect.Result {
	r := newReader(in, rooTool, rooName)
	switch in.File.Kind {
	case KindRooMCP:
		r.mcp()
	case KindRooModes:
		r.modes()
	}
	return r.finish(rooLimits)
}

// RuleRecords is what a rule file says about Cline: a user's own file shows it
// is used. A project's file, and one in the shared .agents folder, show nothing.
func RuleRecords(in collect.Input) collect.Result {
	if strings.Contains(slashed(in.File.Path.Raw()), "/.agents/") {
		return collect.Result{}
	}
	return ruleRecords(in, clineTool, clineName)
}

// RooRuleRecords is RuleRecords for Roo Code.
func RooRuleRecords(in collect.Input) collect.Result {
	return ruleRecords(in, rooTool, rooName)
}

func ruleRecords(in collect.Input, tool, name string) collect.Result {
	if sc := model.Scope(in.File.Scope); sc == model.ScopeProject || sc == model.ScopeLocal {
		return collect.Result{}
	}
	r := newReader(in, tool, name)
	r.approvalState()
	res := r.Result()
	res.Records = slices.DeleteFunc(res.Records, isSource)
	return res
}

func isSource(r model.Record) bool {
	_, ok := r.(*model.Source)
	return ok
}

type reader struct {
	*scaffold.Sink
	roo       bool
	approvals []approval
	seen      map[*parse.Node]bool
}

func newReader(in collect.Input, tool, name string) *reader {
	r := &reader{Sink: scaffold.New(in, tool, name, model.CodingAgent, "user"), roo: tool == rooTool, seen: map[*parse.Node]bool{}}
	r.Ctx.Adjust = r.adjust
	r.Ctx.Twin = r.twin
	return r
}

func (r *reader) approvalState() *model.Context {
	c := r.FileContext()
	r.Mode(c, r.Scope(), model.ModeApprovalState, "not-in-files")
	return c
}

func (r *reader) finish(limits string) collect.Result {
	r.approvalState()
	r.Limits(limits)
	res := r.Result()
	r.CapCredentials(&res)
	if sc := r.Scope(); sc == model.ScopeProject || sc == model.ScopeLocal {
		res.Unproven = []model.ID{r.Agent.ID}
	}
	return res
}

func (r *reader) note(rule, reason, msg string) {
	r.Note(model.Note{Rule: rule, Reason: reason, Source: r.Src, Path: r.In.File.Path, Message: model.T(msg)})
}

func slashed(p string) string { return strings.ReplaceAll(p, `\`, "/") }

// oneLine is a name from a file made safe to put in a line of a list.
func oneLine(s string) string {
	return strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || c == '\u2028' || c == '\u2029' {
			return ' '
		}
		return c
	}, mcpconf.Short(s))
}

func holdsPlaceholder(s string) bool {
	_, ok := mcpconf.FindPlaceholder(s)
	return ok
}
