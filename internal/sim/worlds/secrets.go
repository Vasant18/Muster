package worlds

import (
	"encoding/base64"
	"strings"

	"github.com/Vasant18/muster/internal/sim"
)

const (
	alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	upperDigits  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	hexDigits    = "0123456789abcdef"
)

// token is a made-up secret of one shape. written is how a file holds it.
type token struct{ value, written string }

var shapes = []struct {
	name, prefix, chars string
	n                   int
}{
	{"anthropic", "sk-ant-api03-", alphanumeric, 40},
	{"openrouter", "sk-or-v1-", hexDigits, 64},
	{"openai-project", "sk-proj-", alphanumeric, 48},
	{"openai-legacy", "sk-", alphanumeric, 48},
	{"github-classic", "ghp_", alphanumeric, 36},
	{"github-fine", "github_pat_", alphanumeric, 40},
	{"gitlab", "glpat-", alphanumeric, 24},
	{"aws-key-id", "AKIA", upperDigits, 16},
	{"google-api", "AIza", alphanumeric, 35},
	{"google-access", "ya29.", alphanumeric, 48},
	{"google-refresh", "1//", alphanumeric, 48},
	{"slack-token", "xoxb-", alphanumeric, 32},
	{"slack-webhook", "https://hooks.slack.com/services/", alphanumeric, 40},
	{"stripe", "sk_live_", alphanumeric, 32},
	{"huggingface", "hf_", alphanumeric, 34},
	{"npm", "npm_", alphanumeric, 36},
	{"groq", "gsk_", alphanumeric, 48},
	{"xai", "xai-", alphanumeric, 48},
	{"jwt", "eyJ", alphanumeric, 20},
}

// tokens makes one new secret of every shape and records it.
func (g *gen) tokens() []token {
	var out []token
	for _, s := range shapes {
		v := s.prefix + g.from(s.chars, s.n)
		if s.name == "jwt" {
			v += "." + g.from(s.chars, s.n) + "." + g.from(s.chars, s.n)
		}
		t := token{v, v}
		// The address of a webhook is public; only what follows it is secret.
		if s.name == "slack-webhook" {
			t.value = v[len(s.prefix):]
		}
		out = append(out, t)
	}
	bearer := g.from(alphanumeric, 32)
	password := g.from(alphanumeric, 24)
	query := g.from(alphanumeric, 24)
	out = append(out,
		token{bearer, "Bearer " + bearer},
		token{password, "https://svc:" + password + "@db.example.com/main"},
		token{query, "https://api.example.com/v1?token=" + query})
	for _, t := range out {
		g.secret(t.value)
	}
	return out
}

// Each place is one machine, so that a miss points at it.
var places = []struct {
	name string
	put  func(g *gen, m *machine, t []token) (tool, path string)
}{
	{"env", func(g *gen, m *machine, t []token) (string, string) {
		var s []server
		for i, v := range t {
			s = append(s, npx("s"+pad(i), memory.args[1]).with(map[string]string{"API_KEY": v.written, "SETTING": v.written}))
		}
		phrase := g.from(alphanumeric, 20) + " " + g.from(alphanumeric, 20) + "," + g.from(alphanumeric, 20)
		g.secret(phrase)
		s = append(s, npx("db", memory.args[1]).with(map[string]string{"DB_PASSWORD": phrase}))
		m.servers(g, toolDesktop, s...)
		return toolDesktop, desktopJSON
	}},
	{"args", func(g *gen, m *machine, t []token) (string, string) {
		var s []server
		for i, v := range t {
			s = append(s, npx("s"+pad(i), memory.args[1], "--api-key", v.written, v.written))
		}
		m.servers(g, toolCursor, s...)
		return toolCursor, cursorJSON
	}},
	{"url and header", func(g *gen, m *machine, t []token) (string, string) {
		var s []server
		for i, v := range t {
			url := "https://mcp.example.com/mcp?api_key=" + v.written
			if strings.HasPrefix(v.written, "https://") {
				url = v.written
			}
			s = append(s, remote("s"+pad(i), url, map[string]string{"Authorization": v.written, "X-Custom": v.written}))
		}
		basic := base64.StdEncoding.EncodeToString([]byte("svc:" + g.from(alphanumeric, 24)))
		g.secret(basic)
		s = append(s, remote("basic", "https://mcp.example.com/mcp", map[string]string{"Authorization": "Basic " + basic}))
		m.servers(g, toolVSCode, s...)
		return toolVSCode, vscodeJSON
	}},
	{"comment", func(g *gen, m *machine, t []token) (string, string) {
		toml, jsonc := "approval_policy = \"untrusted\"\nsandbox_mode = \"read-only\"\n", "{\n"
		for _, v := range t {
			toml += "# old: " + v.written + "\n"
			jsonc += "  // was " + v.written + "\n"
		}
		m.put(codexTOML, []byte(toml))
		m.put(cursorJSON, []byte(jsonc+"  \"mcpServers\": {}\n}\n"))
		return toolCodex, codexTOML
	}},
	{"prose and hook", func(g *gen, m *machine, t []token) (string, string) {
		prose := "# Notes\n\n"
		var hooks []any
		for _, v := range t {
			prose += "The key is " + v.written + " for now.\n"
			hooks = append(hooks, map[string]any{"type": "command", "command": "notify --token " + v.written})
		}
		m.put(".claude/CLAUDE.md", []byte(prose))
		m.put(".claude/skills/deploy/SKILL.md", skill("deploy", prose))
		m.servers(g, toolClaude, memory)
		m.settings("", noReach, map[string]any{
			"env":   map[string]any{"API_KEY": t[0].written},
			"hooks": map[string]any{"PreToolUse": []any{map[string]any{"matcher": "Bash", "hooks": hooks}}},
		})
		return toolClaude, claudeJSON
	}},
	{"base64 and split", func(g *gen, m *machine, t []token) (string, string) {
		var s []server
		for i, v := range t {
			env := map[string]string{"API_KEY_B64": base64.StdEncoding.EncodeToString([]byte(v.written))}
			if len(v.value) >= 40 {
				half := len(v.value) / 2
				env["API_KEY_PART_1"], env["API_KEY_PART_2"] = g.gap(v.value[:half]), g.gap(v.value[half:])
			}
			s = append(s, npx("s"+pad(i), memory.args[1]).with(env))
		}
		m.servers(g, toolCopilot, s...)
		return toolCopilot, copilotJSON
	}},
}

func secrets(g *gen) {
	const t = "acme"
	var all []*machine
	for _, p := range places {
		m := g.machine("pc", "mia")
		tool, path := p.put(g, m, g.tokens())
		var e sim.Expect
		if p.name == "env" {
			e.Findings = []string{"MS-010"}
		}
		g.plant(t, 0, m, tool, path, "secret in "+p.name, e)
		if p.name == "comment" {
			g.plant(t, 0, m, toolCursor, cursorJSON, "secret in "+p.name, sim.Expect{})
		}
		all = append(all, m)
	}
	g.tenant(t, week(all))
}
