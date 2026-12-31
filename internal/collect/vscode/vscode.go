// Package vscode reads Visual Studio Code's MCP and chat settings (the
// "vscode" agent) and GitHub Copilot's own files (the "copilot" agent): the
// two generations of MCP server files, VS Code's user and workspace settings
// that decide what chat tools may do without asking, and the Copilot CLI's
// config. Instruction files are read by the instructions collector.
package vscode

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/cline"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const (
	// Name is the VS Code collector's name and its agent's tool; CopilotName is
	// Copilot's.
	Name        = "vscode"
	CopilotName = "copilot"
	version     = "1"

	// File kinds.
	KindMCP           = "vscode/mcp"
	KindSettings      = "vscode/settings"
	KindCopilotMCP    = "copilot/mcp"
	KindCopilotConfig = "copilot/config"
)

// Collector reads VS Code's files.
type Collector struct{}

func (Collector) Name() string    { return Name }
func (Collector) Version() string { return version }

func (Collector) Claims(f collect.File) bool { return f.Kind == KindMCP || f.Kind == KindSettings }

// Collect never fails: a file it cannot read becomes a Source and a note.
func (Collector) Collect(in collect.Input) collect.Result {
	s := scaffold.New(in, Name, "Visual Studio Code", model.CodingAgent, "user")
	root := s.Parse(parse.JSONC) // comments and trailing commas
	c := s.FileContext()
	switch in.File.Kind {
	case KindMCP:
		if root != nil {
			readMCP(s, c, root, "servers", KindCopilotMCP, "mcpServers")
			s.Unknown(root, "", []string{"servers", "inputs", "version"}, "")
			if v := root.Get("inputs"); v != nil && v.Kind != parse.List {
				s.Shape(v, "/inputs", "list")
			}
		}
		s.Limits("VS Code starts an MCP server when the person starts it or when chat.mcp.autostart says so: which servers run is not in this file, so every declared server counts as active if enabled")
	case KindSettings:
		if root != nil {
			settings(s, c, root)
		}
	}
	res := s.Result()
	if in.File.Kind == KindSettings {
		cline.AddRooSettings(&res, in, root)
	}
	return res
}

// CopilotCollector reads GitHub Copilot's files.
type CopilotCollector struct{}

func (CopilotCollector) Name() string    { return CopilotName }
func (CopilotCollector) Version() string { return version }

func (CopilotCollector) Claims(f collect.File) bool {
	return f.Kind == KindCopilotMCP || f.Kind == KindCopilotConfig
}

// Collect never fails: a file it cannot read becomes a Source and a note.
func (CopilotCollector) Collect(in collect.Input) collect.Result {
	s := scaffold.New(in, CopilotName, "GitHub Copilot", model.CodingAgent, "user")
	root := s.Parse(parse.JSONC)
	c := s.FileContext()
	switch in.File.Kind {
	case KindCopilotMCP:
		if root != nil {
			readMCP(s, c, root, "mcpServers", KindMCP, "servers")
			s.Unknown(root, "", []string{"mcpServers"}, "")
		}
		s.Limits("Copilot keeps which servers are switched on in its own state: every declared server counts as active if enabled")
	case KindCopilotConfig:
		copilotConfig(s, c, root)
	}
	return s.Result()
}

// readMCP reads the servers map under key and marks every server whose name
// the other generation's file also defines for the same user and place:
// which file a tool prefers is the tool's choice, so both readings stand.
func readMCP(s *scaffold.Sink, c *model.Context, root *parse.Node, key, otherKind, otherKey string) {
	es := s.Servers(c, root, key, nil)
	s.EnvFiles(root, key)
	if len(es) == 0 {
		return
	}
	other := namesIn(s.In, otherKind, otherKey)
	for _, e := range es {
		if other[e.Name] {
			e.Server.Ambiguous = true
		}
	}
}

// namesIn lists the server names the related files of a kind define under key,
// for the same OS user and the same project (or none, for user files).
func namesIn(in collect.Input, kind, key string) map[string]bool {
	out := map[string]bool{}
	own := collect.FileProject(in.File, in.File.User.Raw())
	if !isProjectScope(in.File.Scope) {
		own = ""
	}
	for _, r := range in.Related {
		if r.File.Kind != kind || r.File.User.Raw() != in.File.User.Raw() {
			continue
		}
		theirs := ""
		if isProjectScope(r.File.Scope) {
			theirs = collect.FileProject(r.File, r.File.User.Raw())
		}
		if theirs != own {
			continue
		}
		t, _ := collect.TreeOf(r, parse.JSONC, parse.ConfigLimits(nil))
		if t == nil {
			continue
		}
		for _, m := range t.Root.All(key) {
			if m != nil && m.Kind == parse.Map {
				for _, e := range m.Entries {
					out[e.Key] = true
				}
			}
		}
	}
	return out
}

func isProjectScope(s string) bool {
	return s == string(model.ScopeProject) || s == string(model.ScopeLocal)
}

// Settings keys. The global auto-approve setting has had two names.
var globalAutoApprove = []string{"chat.tools.global.autoApprove", "chat.tools.autoApprove"}

type patternSetting struct{ key, mode string }

var patternSettings = []patternSetting{
	{"chat.tools.terminal.autoApprove", model.ModeTerminalAutoApprove},
	{"chat.tools.edits.autoApprove", model.ModeEditsAutoApprove},
	{"chat.tools.urls.autoApprove", model.ModeURLsAutoApprove},
}

// settings reads the chat settings that decide what a tool may do without
// asking, and the servers a settings file can hold under "mcp".
func settings(s *scaffold.Sink, c *model.Context, root *parse.Node) {
	scope := s.Scope()
	// Global auto-approve is the one setting analysis reads: it makes every
	// tool run without asking, which is the "yolo" mode. A workspace file may
	// not be honoured for it; it is read anyway, because missing it is worse.
	yolo := false
	for _, key := range globalAutoApprove {
		for _, v := range root.All(key) {
			on, ok := v.Truth()
			switch {
			case ok:
				yolo = yolo || on
			case v.Kind == parse.Null:
			default:
				// A string or number that spells "on" is read as on (the riskier
				// reading) and reported: VS Code expects a boolean.
				if t, isScalar := scaffold.Scalar(v); isScalar && truthy(t) {
					yolo = true
				}
				s.Shape(v, "/"+parse.EscapePointer(key), "boolean")
			}
		}
	}
	if yolo {
		s.Mode(c, scope, model.ModePermission, "yolo")
	}
	for _, ps := range patternSettings {
		var approved []string
		for _, m := range root.All(ps.key) {
			approved = append(approved, approvedPatterns(s, m, "/"+parse.EscapePointer(ps.key))...)
		}
		if len(approved) > 0 {
			s.Mode(c, scope, ps.mode, strings.Join(approved, "\n"))
		}
	}
	for _, v := range root.All("chat.mcp.access") {
		if t, ok := v.Str(); ok {
			s.Mode(c, scope, model.ModeMcpAccess, t)
		} else {
			s.Shape(v, "/chat.mcp.access", "string")
		}
	}
	for _, m := range root.All("mcp") {
		if m.Kind != parse.Map {
			s.Shape(m, "/mcp", "map")
			continue
		}
		for _, sv := range m.All("servers") {
			s.ServersAt(c, sv, "/mcp/servers", nil)
		}
	}
	s.Limits("the pattern lists (terminal, edits, URLs) are kept as evidence; analysis reads the global auto-approve setting only, and VS Code may ignore some of these settings in a workspace file")
}

// approvedPatterns lists the patterns a map of pattern to true or to an object
// with approve=true allows. Entries of any other kind are reported, not read.
func approvedPatterns(s *scaffold.Sink, m *parse.Node, ptr string) []string {
	if m.Kind == parse.Null {
		return nil
	}
	if m.Kind != parse.Map {
		s.Shape(m, ptr, "map")
		return nil
	}
	var out []string
	allow := func(pattern string) {
		// A pattern that held a secret is left to the sweep, not quoted.
		if _, secret := mcpconf.FindPlaceholder(pattern); !secret {
			out = append(out, pattern)
		}
	}
	for _, e := range m.Entries {
		at := ptr + "/" + parse.EscapePointer(e.Key)
		switch e.Value.Kind {
		case parse.Bool:
			if e.Value.Value == "true" {
				allow(e.Key)
			}
		case parse.Map:
			on, ok := e.Value.Get("approve").Truth()
			if ok && on {
				allow(e.Key)
			} else if !ok {
				s.Shape(e.Value.Get("approve"), at+"/approve", "boolean")
			}
		case parse.Null:
		default:
			s.Shape(e.Value, at, "boolean")
		}
	}
	return out
}

func truthy(t string) bool {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

// copilotConfig reads ~/.copilot/config.json for what it says about a login:
// a token written into the file is a literal credential (the placeholder
// sweep finds it); a login with no token in the file is kept by the operating
// system's keychain, which Muster presumes and cannot see.
func copilotConfig(s *scaffold.Sink, c *model.Context, root *parse.Node) {
	if root == nil || root.Kind != parse.Map {
		return
	}
	for _, key := range []string{"trusted_folders", "logged_in_users"} {
		if v := root.Get(key); v != nil && v.Kind != parse.List && v.Kind != parse.Null {
			s.Shape(v, "/"+key, "list")
		}
	}
	literal := false
	root.Walk(func(_ string, n *parse.Node) bool {
		if n.Kind == parse.String {
			if _, ok := mcpconf.FindPlaceholder(n.Value); ok {
				literal = true
			}
		}
		return !literal
	})
	if !literal && (root.Has("logged_in_users") || root.Has("last_logged_in_user")) {
		s.Add(mcpconf.Cred(s.Ctx, model.PlaceKeychainPresumed, "/logged_in_users", "login", mcpconf.Placeholder{}, root.Line))
	}
	if t := root.Get("trusted_folders"); t != nil && t.Kind == parse.List {
		var folders []string
		for _, it := range t.Items {
			if f, ok := it.Str(); ok {
				folders = append(folders, f)
			}
		}
		if len(folders) > 0 {
			s.Mode(c, model.ScopeUser, model.ModeTrustedFolders, strings.Join(slices.Compact(folders), "\n"))
		}
	}
}
