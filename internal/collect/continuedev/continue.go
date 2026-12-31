// Package continuedev reads what Continue leaves on a host: its config and block
// files, the config script and the names of the keys in its .env files.
package continuedev

import (
	"slices"
	"strings"
	"unicode"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
)

const (
	agentTool = "continue"
	agentName = "Continue"
)

// The kinds of file the allowlist collects. Rules are read by the instructions
// collector; RuleRecords adds what only Continue knows.
const (
	KindConfig      = "continue/config"
	KindBlock       = "continue/block"
	KindRules       = "continue/rules"
	KindCredentials = "continue/credentials"
	KindScript      = "continue/script"
)

const limits = "tool policies, which say what runs without asking, are stored outside these files"

// Collector reads Continue's files.
type Collector struct{}

func (Collector) Name() string    { return agentTool }
func (Collector) Version() string { return "1" }

func (Collector) Claims(f collect.File) bool {
	switch f.Kind {
	case KindConfig, KindBlock, KindCredentials, KindScript:
		return true
	}
	return false
}

func (Collector) Collect(in collect.Input) collect.Result {
	if in.File.Kind == KindCredentials && !usedBy(in) {
		return collect.Result{Records: []model.Record{collect.Source(in, agentTool, "1", "", nil, false)}}
	}
	r := newReader(in)
	switch in.File.Kind {
	case KindConfig, KindBlock:
		r.config()
	case KindScript:
		r.script()
	case KindCredentials:
		r.CredentialFile()
	}
	r.policyState()
	r.Limits(limits)
	res := r.Result()
	r.CapCredentials(&res)
	if inProject(in.File) {
		res.Unproven = []model.ID{r.Agent.ID}
	}
	return res
}

func inProject(f collect.File) bool {
	sc := model.Scope(f.Scope)
	return sc == model.ScopeProject || sc == model.ScopeLocal
}

// usedBy says whether a .env file can be Continue's: any program uses the one
// at the top of a project, so there the user must have Continue files too.
func usedBy(in collect.Input) bool {
	if !inProject(in.File) || strings.Contains(slashed(in.File.Path.Raw()), "/.continue/") {
		return true
	}
	return slices.ContainsFunc(in.Related, func(o collect.Input) bool {
		return !inProject(o.File) && o.File.User.Raw() == in.File.User.Raw()
	})
}

// RuleRecords is what a rule file says about Continue: a user's own file shows
// it is used, a project's shows nothing.
func RuleRecords(in collect.Input) collect.Result {
	if inProject(in.File) {
		return collect.Result{}
	}
	r := newReader(in)
	r.policyState()
	res := r.Result()
	res.Records = slices.DeleteFunc(res.Records, func(x model.Record) bool {
		_, ok := x.(*model.Source)
		return ok
	})
	return res
}

type reader struct {
	*scaffold.Sink
	used         int // blocks used by reference
	endpoints    map[string]bool
	destinations map[string]bool
	providers    map[string]bool
	merge        map[string]bool
}

func newReader(in collect.Input) *reader {
	r := &reader{Sink: scaffold.New(in, agentTool, agentName, model.CodingAgent, "user"),
		endpoints: map[string]bool{}, destinations: map[string]bool{}, providers: map[string]bool{}, merge: map[string]bool{}}
	r.Ctx.Adjust = r.adjust
	return r
}

func (r *reader) policyState() {
	r.Mode(r.FileContext(), r.Scope(), model.ModeToolPolicyState, "not-in-files")
}

// script records config.ts, which Continue runs. It is never interpreted.
func (r *reader) script() {
	r.Hook(r.FileContext(), r.Scope(), "config-script", "", model.HandlerCommand, r.In.File.Path.Raw(), 0, "", false)
	for _, n := range instructions.Scan(r.In, r.In.Text) {
		r.Note(n)
	}
	if p, ok := mcpconf.FindPlaceholder(string(r.In.Text)); ok {
		r.Add(mcpconf.Cred(r.Ctx, model.PlaceConfigLiteral, "", "config script", p, 0))
	}
	r.Format = ""
}

func (r *reader) note(rule, reason, ptr string, line int, msg string) {
	r.Note(model.Note{Rule: rule, Reason: reason, Source: r.Src, Path: r.In.File.Path, Line: line, Pointer: model.T(ptr), Message: model.T(msg)})
}

func slashed(p string) string { return strings.ReplaceAll(p, `\`, "/") }

// oneLine is a value from a file made safe to put in a line of a list.
func oneLine(s string) string {
	return strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || c == ' ' || c == ' ' {
			return ' '
		}
		return c
	}, mcpconf.Short(s))
}
