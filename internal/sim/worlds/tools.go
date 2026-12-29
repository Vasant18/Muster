package worlds

import (
	"cmp"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
)

func fsMode(m uint32) fs.FileMode { return fs.FileMode(m) }

// server is one MCP server definition, written the way each tool writes it.
type server struct {
	name, command string
	args          []string
	env           map[string]string
	url           string
	headers       map[string]string
}

func npx(name, pkg string, args ...string) server {
	return server{name: name, command: "npx", args: append([]string{"-y", pkg}, args...)}
}

func uvx(name, pkg string) server { return server{name: name, command: "uvx", args: []string{pkg}} }

func remote(name, url string, headers map[string]string) server {
	return server{name: name, url: url, headers: headers}
}

func (s server) with(env map[string]string) server {
	s.env = env
	return s
}

// Pinned servers from the catalogue.
var (
	memory     = npx("memory", "@modelcontextprotocol/server-memory@2025.8.4")
	filesystem = npx("files", "@modelcontextprotocol/server-filesystem@2025.8.21", "/srv/shared/docs")
	fetch      = uvx("fetch", "mcp-server-fetch==2025.4.7")
	gmail      = npx("mail", "@modelcontextprotocol/server-gmail@1.0.2")
)

func (s server) json(typed bool) map[string]any {
	m := map[string]any{}
	if s.url != "" {
		m["type"], m["url"] = "http", s.url
		if len(s.headers) > 0 {
			m["headers"] = s.headers
		}
		return m
	}
	if typed {
		m["type"] = "stdio"
	}
	m["command"], m["args"] = s.command, s.args
	if len(s.env) > 0 {
		m["env"] = s.env
	}
	return m
}

func serverMap(typed bool, servers []server) map[string]any {
	m := map[string]any{}
	for _, s := range servers {
		m[s.name] = s.json(typed)
	}
	return m
}

const (
	toolClaude  = "claude-code"
	toolAction  = "anthropics/claude-code-action"
	toolDesktop = "claude-desktop"
	toolCursor  = "cursor"
	toolVSCode  = "vscode"
	toolCodex   = "codex"
	toolCopilot = "copilot"

	claudeJSON     = ".claude.json"
	claudeSettings = ".claude/settings.json"
	desktopJSON    = "Library/Application Support/Claude/claude_desktop_config.json"
	cursorJSON     = ".cursor/mcp.json"
	vscodeJSON     = "Library/Application Support/Code/User/mcp.json"
	codexTOML      = ".codex/config.toml"
	codexAuth      = ".codex/auth.json"
	copilotJSON    = ".copilot/mcp-config.json"
)

var tools = []string{toolClaude, toolDesktop, toolCursor, toolVSCode, toolCodex, toolCopilot}

var configPath = map[string]string{toolClaude: claudeJSON, toolDesktop: desktopJSON, toolCursor: cursorJSON,
	toolVSCode: vscodeJSON, toolCodex: codexTOML, toolCopilot: copilotJSON}

// servers writes a tool's server list to the file that tool reads.
func (m *machine) servers(g *gen, tool string, servers ...server) {
	switch tool {
	case toolClaude:
		m.put(claudeJSON, doc(map[string]any{"numStartups": 1 + g.r.IntN(400), "mcpServers": serverMap(false, servers)}))
		if !m.has(claudeSettings) {
			m.settings("", nil, nil)
		}
	case toolVSCode:
		m.put(vscodeJSON, doc(map[string]any{"servers": serverMap(true, servers)}))
	case toolCodex:
		m.codex("untrusted", "read-only", false, servers...)
	default:
		m.put(configPath[tool], doc(map[string]any{"mcpServers": serverMap(false, servers)}))
	}
}

// settings writes Claude Code's user settings. The mode is always written: an
// unset one starts Claude Code in auto mode, which is a finding of its own.
func (m *machine) settings(mode string, deny []string, more map[string]any) {
	perms := map[string]any{"defaultMode": cmp.Or(mode, "default")}
	if len(deny) > 0 {
		perms["deny"] = deny
	}
	s := map[string]any{"permissions": perms}
	maps.Copy(s, more)
	m.put(claudeSettings, doc(s))
}

var noReach = []string{"Bash", "WebFetch", "WebSearch"}

func (m *machine) codex(approval, sandbox string, web bool, servers ...server) {
	var b strings.Builder
	fmt.Fprintf(&b, "approval_policy = %q\nsandbox_mode = %q\n", approval, sandbox)
	if sandbox == "workspace-write" {
		b.WriteString("\n[sandbox_workspace_write]\nnetwork_access = false\n")
	}
	if web {
		b.WriteString("\n[tools]\nweb_search = true\n")
	}
	for _, s := range servers {
		fmt.Fprintf(&b, "\n[mcp_servers.%q]\n", s.name)
		if s.url != "" {
			fmt.Fprintf(&b, "url = %q\n", s.url)
			continue
		}
		quoted := make([]string, len(s.args))
		for i, a := range s.args {
			quoted[i] = fmt.Sprintf("%q", a)
		}
		fmt.Fprintf(&b, "command = %q\nargs = [%s]\n", s.command, strings.Join(quoted, ", "))
		if len(s.env) > 0 {
			fmt.Fprintf(&b, "\n[mcp_servers.%q.env]\n", s.name)
			for _, k := range slices.Sorted(maps.Keys(s.env)) {
				fmt.Fprintf(&b, "%q = %q\n", k, s.env[k])
			}
		}
	}
	m.put(codexTOML, []byte(b.String()))
}

// tidy sets a tool up so that it can neither reach out nor run code unasked.
func (m *machine) tidy(g *gen, tool string) string {
	m.servers(g, tool, memory)
	if tool == toolClaude {
		m.settings("", noReach, nil)
	}
	return configPath[tool]
}

// open sets a tool up with private data, untrusted input and a way out.
func (m *machine) open(g *gen, tool string) string {
	if tool == toolCodex {
		m.codex("never", "danger-full-access", true, filesystem, fetch)
		return codexTOML
	}
	m.servers(g, tool, filesystem, fetch)
	return configPath[tool]
}
