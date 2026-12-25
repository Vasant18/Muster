package analysis

import (
	"strings"
	"unicode"
)

// rule is a parsed permission rule: Tool, Tool(specifier), mcp__server,
// mcp__server__tool, or a name ending in "*".
type rule struct {
	tool    string
	spec    string
	hasSpec bool
	ok      bool
}

func parseRule(s string) rule {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 4096 || strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || r == unicode.ReplacementChar || unicode.Is(unicode.Cf, r)
	}) >= 0 {
		return rule{}
	}
	i := strings.IndexByte(s, '(')
	if i < 0 {
		if strings.ContainsAny(s, ") \t") {
			return rule{}
		}
		return rule{tool: s, ok: true}
	}
	tool := s[:i]
	if tool == "" || !strings.HasSuffix(s, ")") || strings.ContainsAny(tool, ") \t") {
		return rule{}
	}
	return rule{tool: tool, spec: strings.TrimSpace(s[i+1 : len(s)-1]), hasSpec: true, ok: true}
}

// whole reports whether the rule covers every use of its tool.
func (r rule) whole() bool {
	switch r.spec {
	case "", "*", ":*", "**", "* *":
		return true
	}
	return !r.hasSpec
}

// matches reports whether the rule names the tool. A tool is given by its
// candidate names (the built-in name, or mcp__server__tool and mcp__server).
// loose is used for allow rules: case is ignored, and a rule for one tool of
// a server whose tools are not known counts for the whole server.
func (r rule) matches(names []string, loose bool) bool {
	if !r.ok {
		return false
	}
	eq := func(a, b string) bool {
		if loose {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	prefix := func(s, p string) bool {
		if loose {
			return len(s) >= len(p) && strings.EqualFold(s[:len(p)], p)
		}
		return strings.HasPrefix(s, p)
	}
	for _, n := range names {
		switch {
		case r.tool == "*":
			return true
		case strings.HasSuffix(r.tool, "*") && prefix(n, strings.TrimSuffix(r.tool, "*")):
			return true
		case eq(r.tool, n):
			return true
		case strings.HasPrefix(n, "mcp__") && prefix(n, r.tool+"__") && strings.HasPrefix(r.tool, "mcp__"):
			return true
		case loose && strings.HasPrefix(n, "mcp__") && strings.Count(n, "__") == 1 && prefix(r.tool, n+"__"):
			return true
		}
	}
	return false
}

// riskyCommands are interpreters and network tools: a prefix allow rule for
// one of them allows anything.
var riskyCommands = map[string]bool{"curl": true, "wget": true, "python": true, "node": true, "bash": true, "sh": true,
	"zsh": true, "ssh": true, "nc": true, "ncat": true, "netcat": true, "socat": true, "perl": true, "ruby": true,
	"deno": true, "bun": true, "env": true, "eval": true, "sudo": true, "scp": true, "rsync": true, "ftp": true,
	"telnet": true, "powershell": true, "pwsh": true, "php": true, "osascript": true, "xargs": true, "npx": true}

// broadAllow reports whether an allow rule matches every command or tool
// (MS-031): Bash, Bash(*), *, mcp__*, or a prefix rule for an interpreter or
// network tool.
func broadAllow(text string) bool {
	r := parseRule(text)
	if !r.ok {
		return false
	}
	t := strings.ToLower(r.tool)
	if t == "*" || t == "mcp__*" || t == "mcp*" {
		return true
	}
	shell := t == "bash" || t == "shell" || t == "run_shell_command" || t == "shelltool"
	if !shell {
		return false
	}
	if r.whole() {
		return true
	}
	return riskyCommands[commandWord(r.spec)]
}

// commandWord is the program a Bash specifier starts with: the base name,
// lower case, without a version suffix.
func commandWord(spec string) string {
	spec = strings.TrimSpace(spec)
	spec = strings.TrimSuffix(spec, ":*")
	spec = strings.TrimSuffix(spec, "*")
	f := strings.FieldsFunc(spec, func(r rune) bool { return r == ' ' || r == ':' || r == '\t' })
	if len(f) == 0 {
		return ""
	}
	w := strings.ToLower(f[0])
	w = strings.Trim(w, `"'`)
	if i := strings.LastIndexAny(w, `/\`); i >= 0 {
		w = w[i+1:]
	}
	w = strings.TrimSuffix(w, ".exe")
	return strings.TrimRight(w, "0123456789.")
}
