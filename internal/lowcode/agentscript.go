package lowcode

import (
	"strings"
)

// scriptInfo is what is read from an Agent Script file: the developer name and
// agent type, the default agent user, and each action target as written.
// Instructions and system messages are never read.
type scriptInfo struct {
	developer string
	agentType string
	user      string
	targets   []string
	cut       int // lines over MaxString
}

// parseAgentScript reads the few lines of an .agent file that matter. The text
// is data: nothing in it is evaluated or run, and a line that looks like code
// or a template is kept as text.
func parseAgentScript(data []byte) scriptInfo {
	var out scriptInfo
	block := ""
	for _, raw := range strings.Split(string(data), "\n") {
		if len(raw) > MaxString {
			raw = cutUTF8(raw, MaxString)
			out.cut++
		}
		line := strings.TrimRight(raw, "\r \t")
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			block = ""
			if name, ok := strings.CutSuffix(trim, ":"); ok {
				if w := strings.Fields(name); len(w) > 0 {
					block = strings.ToLower(w[0])
				}
			}
		}
		key, val, ok := strings.Cut(trim, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = unquote(strings.TrimSpace(val))
		switch {
		case key == "target" && val != "":
			out.targets = append(out.targets, val)
		case block == "config" && key == "developer_name":
			out.developer = val
		case block == "config" && key == "agent_type":
			out.agentType = val
		case block == "access" && key == "default_agent_user":
			out.user = val
		}
	}
	return out
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	}
	if len(s) > 253 {
		s = cutUTF8(s, 253)
	}
	return s
}

// scriptTarget splits an action target such as flow://Name into the invocation
// target type it stands for and the name. A target with no scheme, or an
// expression, has no type.
func scriptTarget(t string) (typ, name string, dynamic bool) {
	if isExpr(t) {
		return "", "", true
	}
	scheme, rest, ok := strings.Cut(t, "://")
	if !ok {
		return "", t, false
	}
	switch strings.ToLower(scheme) {
	case "flow":
		return "flow", rest, false
	case "apex":
		return "apex", rest, false
	case "prompt":
		return "generatePromptResponse", rest, false
	}
	return scheme, rest, false
}
