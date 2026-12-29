package census

import (
	"cmp"
	"slices"
	"strconv"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
)

// combine folds another file's reading from the same bundle into r. Each file
// tells part of the story, so nothing it states is dropped and the riskier
// value stands.
func combine(r, o model.Record) {
	r.Rec().Ambiguous = r.Rec().Ambiguous || o.Rec().Ambiguous
	switch x := r.(type) {
	case *model.Source:
		y := o.(*model.Source)
		if unread(y.Parse) > unread(x.Parse) {
			x.Parse = y.Parse
		}
		if x.Collector == "" {
			x.Collector, x.CollectorVersion, x.Format = y.Collector, y.CollectorVersion, y.Format
		}
	case *model.Agent:
		y := o.(*model.Agent)
		x.Contexts = union(x.Contexts, y.Contexts)
		x.Modes = analysis.LooserModes(x.Modes, y.Modes)
		x.SeenRunning = x.SeenRunning || y.SeenRunning
		if x.ToolVersion.IsZero() {
			x.ToolVersion = y.ToolVersion
		}
	case *model.Context:
		y := o.(*model.Context)
		x.Servers = union(x.Servers, y.Servers)
		x.ActiveServers = union(x.ActiveServers, y.ActiveServers)
		// A file with no sandbox says nothing about it.
		if x.Sandbox == "" || y.Sandbox != "" && analysis.SandboxRank(y.Sandbox) > analysis.SandboxRank(x.Sandbox) {
			x.Sandbox = y.Sandbox
		}
	case *model.McpServer:
		y := o.(*model.McpServer)
		if pinRisk[y.Pin] > pinRisk[x.Pin] {
			x.Pin = y.Pin
		}
		if authRisk[y.Auth] > authRisk[x.Auth] {
			x.Auth = y.Auth
		}
		x.Trust = x.Trust || y.Trust
		// No allow list means every tool; a deny holds only if all readings deny.
		if len(x.ToolsAllow) == 0 || len(y.ToolsAllow) == 0 {
			x.ToolsAllow = nil
		} else {
			x.ToolsAllow = unionText(x.ToolsAllow, y.ToolsAllow)
		}
		x.ToolsDeny = slices.DeleteFunc(slices.Clone(x.ToolsDeny), func(t model.Text) bool {
			return !hasText(y.ToolsDeny, t)
		})
	case *model.Hook:
		x.RunsShell = x.RunsShell || o.(*model.Hook).RunsShell
	case *model.Credential:
		y := o.(*model.Credential)
		x.SharedFolder = x.SharedFolder || y.SharedFolder
		if openness(y.FileMode) > openness(x.FileMode) {
			x.FileMode = y.FileMode
		}
	case *model.Skill:
		y := o.(*model.Skill)
		x.HasScripts = x.HasScripts || y.HasScripts
		if x.Version.Raw() != y.Version.Raw() {
			x.Version = model.Text{} // two readings: neither counts as a new version
		}
		x.DeclaredTools = unionText(x.DeclaredTools, y.DeclaredTools)
	}
}

func union[T cmp.Ordered](a, b []T) []T {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

func unionText(a, b []model.Text) []model.Text {
	out := slices.Clone(a)
	for _, t := range b {
		if !hasText(out, t) {
			out = append(out, t)
		}
	}
	return out
}

func hasText(l []model.Text, t model.Text) bool {
	return slices.ContainsFunc(l, func(x model.Text) bool { return x.Raw() == t.Raw() })
}

// openness is the group and other permission bits of an octal mode.
func openness(mode string) uint64 {
	n, _ := strconv.ParseUint(mode, 8, 32)
	return n & 0o077
}

// unread ranks how much of a file went unseen; files with the same content
// share a source, and its worst reading stands.
func unread(p model.ParseState) int {
	switch p {
	case model.ParseOK:
		return 0
	case model.ParseNotes:
		return 1
	}
	return 2
}
