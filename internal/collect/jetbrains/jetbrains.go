// Package jetbrains reads what the JetBrains AI Assistant leaves on a host that
// Muster can read: the outside agents of ~/.jetbrains/acp.json and what of the
// IDE's own MCP server it hands to them. The assistant's own MCP servers are
// kept in XML files that are not read, which the census says for every host
// that has the assistant.
package jetbrains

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
	tool      = "jetbrains-ai"
	agentName = "JetBrains AI Assistant"
)

// The kinds of file the allowlist collects. A product file is collected by name
// only: it shows the assistant is there and is never opened. Rules are read by
// the instructions collector.
const (
	KindACP     = "jetbrains/acp"
	KindProduct = "jetbrains/product"
)

// ReasonMCPNotRead is the note that the assistant's MCP servers are unknown.
const ReasonMCPNotRead = "jetbrains-mcp-not-read"

const (
	// maxTools is the pre-approved tools of the IDE's server that are listed.
	maxTools = 1000
	editor   = "jetbrains"
)

const limits = "the IDE's own settings, among them brave mode, and the server side administration are not read"

// Collector reads the AI Assistant's files.
type Collector struct{}

func (Collector) Name() string    { return editor }
func (Collector) Version() string { return "1" }

func (Collector) Claims(f collect.File) bool { return f.Kind == KindACP || f.Kind == KindProduct }

func (Collector) Collect(in collect.Input) collect.Result {
	s := scaffold.New(in, tool, agentName, model.CodingAgent, "user")
	c := s.FileContext()
	if in.File.Kind == KindACP {
		if root := s.Parse(parse.JSON5); !s.Refused && root != nil && root.Kind == parse.Map {
			settings(s, c, root)
			acp.Read(s, editor, root)
			s.Unknown(root, "", []string{"default_mcp_settings", "agent_servers"}, "")
			s.SecretMembers(root)
		}
		s.Limits(limits)
	}
	mcpNote(s)
	res := s.Result()
	s.CapCredentials(&res)
	return res
}

// mcpNote says, once for each user, that the assistant's MCP servers were not
// read and in how many product folders it was seen.
func mcpNote(s *scaffold.Sink) {
	first := s.In.File.Path.Raw()
	folders := map[string]bool{}
	see := func(f collect.File) {
		if f.Kind == KindProduct {
			folders[productFolder(f.Path.Raw())] = true
		}
	}
	see(s.In.File)
	for _, r := range s.In.Related {
		// A file that import dropped is not read, so it cannot say anything.
		if (r.File.Kind != KindACP && r.File.Kind != KindProduct) || r.File.User.Raw() != s.In.File.User.Raw() ||
			(!r.File.Metadata && r.Text == nil) {
			continue
		}
		see(r.File)
		first = min(first, r.File.Path.Raw())
	}
	if first != s.In.File.Path.Raw() {
		return
	}
	s.Note(model.Note{Rule: "MS-900", Reason: ReasonMCPNotRead, Source: s.Src, Path: s.In.File.Path,
		Message: model.T(fmt.Sprintf("the assistant's own MCP servers are not read (%d IDE product folders seen): this is not a statement that it has none", len(folders)))})
}

// productFolder is the IDE's folder, such as IntelliJIdea2025.3.
func productFolder(path string) string {
	parts := strings.Split(strings.ReplaceAll(path, `\`, "/"), "/")
	for i := len(parts) - 2; i >= 0; i-- {
		if parts[i] == "JetBrains" {
			return parts[i+1]
		}
	}
	return path
}

// switchOn is true when any reading of the key is true or cannot be read, and
// whether it is written at all.
func switchOn(s *scaffold.Sink, maps []*parse.Node, key string) (on, written bool) {
	for _, m := range maps {
		for _, v := range m.All(key) {
			b, ok := v.Truth()
			if v.Kind == parse.Null {
				continue
			}
			written = true
			if !ok {
				s.Shape(v, "/default_mcp_settings/"+key, "bool")
				b = true
			}
			on = on || b
		}
	}
	return on, written
}

// settings reads default_mcp_settings: which MCP servers outside agents get,
// and which tools of the IDE's own server run without asking.
func settings(s *scaffold.Sink, c *model.Context, root *parse.Node) {
	const base = "/default_mcp_settings"
	var maps []*parse.Node
	unreadable := false
	for _, v := range root.All("default_mcp_settings") {
		switch v.Kind {
		case parse.Null:
		case parse.Map:
			maps = append(maps, v)
			s.Unknown(v, base, []string{"use_custom_mcp", "use_idea_mcp", "idea_mcp_allowed_tools"}, "")
		default:
			s.Shape(v, base, "map")
			unreadable = true
		}
	}
	mode := func(name string, on, written bool) {
		if written {
			s.Mode(c, s.Scope(), name, fmt.Sprint(on))
		}
	}
	custom, written := switchOn(s, maps, "use_custom_mcp")
	mode(model.ModeACPCustomMCP, custom, written)
	idea, ideaWritten := switchOn(s, maps, "use_idea_mcp")
	mode(model.ModeACPIdeaMCP, idea || unreadable, ideaWritten || unreadable)
	if ideaWritten && !idea && !unreadable {
		return
	}

	every, listed := unreadable, false
	var tools []string
	line := 0
	for _, m := range maps {
		for _, v := range m.All("idea_mcp_allowed_tools") {
			if v.Kind == parse.Null {
				continue
			}
			listed, line = true, v.Line
			if v.Kind != parse.List {
				s.Shape(v, base+"/idea_mcp_allowed_tools", "list")
				every = true
				continue
			}
			bad := false
			for i, it := range v.Items {
				name, ok := it.Str()
				if !ok {
					if !bad {
						s.Shape(it, base+"/idea_mcp_allowed_tools/"+scaffold.Itoa(i), "string")
						bad = true
					}
					every = true
					continue
				}
				if name != "" {
					tools = append(tools, toolName(name))
				}
			}
		}
	}
	// With the server handed over and no list, every tool of it is approved.
	every = every || idea && !listed
	slices.Sort(tools)
	tools = slices.Compact(tools)
	if len(tools) > maxTools {
		s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: s.Src, Path: s.In.File.Path, Line: line,
			Pointer: model.T(base + "/idea_mcp_allowed_tools"),
			Message: model.T(fmt.Sprintf("%d pre-approved tools were not listed", len(tools)-maxTools))})
		tools, every = tools[:maxTools], true
	}
	if every {
		tools = append(tools, "*")
	}
	for _, t := range tools {
		rule := "mcp__idea__" + t
		s.Permission(c, model.DecisionAllow, rule, rule, line, base+"/idea_mcp_allowed_tools")
	}
}

// toolName is a name as a rule writes it.
func toolName(v string) string {
	return strings.Map(func(c rune) rune {
		if c == '(' || c == ')' || unicode.IsSpace(c) || unicode.IsControl(c) {
			return '_'
		}
		return c
	}, mcpconf.Short(v))
}
