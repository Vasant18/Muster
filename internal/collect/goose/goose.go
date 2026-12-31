// Package goose reads what Goose leaves on a host: its config, permission and
// plugin files, its skills and the names of the keys in secrets.yaml.
package goose

import (
	"fmt"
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
	agentTool = "goose"
	agentName = "Goose"
)

// The kinds of file the allowlist collects. Hints are read by the instructions
// collector; RuleRecords adds what only Goose knows.
const (
	KindConfig     = "goose/config"
	KindPermission = "goose/permission"
	KindSecrets    = "goose/secrets"
	KindHints      = "goose/hints"
	KindSkill      = "goose/skill"
	KindPlugin     = "goose/plugin"
)

// The note reasons only this collector raises.
const (
	ReasonPermissionShape = "unknown-permission-shape"
	ReasonPluginContents  = "plugin-contents-not-read"
)

const limits = "environment variables override the config file, and secrets in the system keychain or files moved with GOOSE_PATH_ROOT are not read"

// Collector reads Goose's files.
type Collector struct{}

func (Collector) Name() string    { return agentTool }
func (Collector) Version() string { return "1" }

func (Collector) Claims(f collect.File) bool {
	switch f.Kind {
	case KindConfig, KindPermission, KindSecrets, KindSkill, KindPlugin:
		return true
	}
	return false
}

func (Collector) Collect(in collect.Input) collect.Result {
	r := newReader(in)
	switch in.File.Kind {
	case KindConfig:
		r.config()
	case KindPermission:
		r.permissions()
	case KindSecrets:
		r.CredentialFile()
	case KindSkill:
		instructions.SkillInto(r.Sink)
	case KindPlugin:
		r.plugin()
	}
	// Goose has no operating-system sandbox.
	r.FileContext().Sandbox = "none"
	r.Limits(limits)
	res := r.Result()
	r.CapCredentials(&res)
	// The .agents folders are shared with other editors, so they show nothing.
	if sc := r.Scope(); sc == model.ScopeProject || sc == model.ScopeLocal || in.File.Kind == KindSkill || in.File.Kind == KindPlugin {
		res.Unproven = []model.ID{r.Agent.ID}
	}
	return res
}

// RuleRecords is what a hints file says about Goose: a user's own file shows it
// is used, a project's shows nothing.
func RuleRecords(in collect.Input) collect.Result {
	if sc := model.Scope(in.File.Scope); sc == model.ScopeProject || sc == model.ScopeLocal {
		return collect.Result{}
	}
	r := newReader(in)
	r.FileContext().Sandbox = "none"
	res := r.Result()
	res.Records = slices.DeleteFunc(res.Records, func(x model.Record) bool {
		_, ok := x.(*model.Source)
		return ok
	})
	return res
}

type reader struct{ *scaffold.Sink }

func newReader(in collect.Input) reader {
	return reader{scaffold.New(in, agentTool, agentName, model.CodingAgent, "user")}
}

func (r reader) note(rule, reason, ptr string, line int, msg string) {
	r.Note(model.Note{Rule: rule, Reason: reason, Source: r.Src, Path: r.In.File.Path, Line: line, Pointer: model.T(ptr), Message: model.T(msg)})
}

func (r reader) unread(ptr string, n int, what string) {
	if n > 0 {
		r.note("MS-900", collect.ReasonLimits, ptr, 0, fmt.Sprintf("%d %s were not read", n, what))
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
