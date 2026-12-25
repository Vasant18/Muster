package repo

import (
	"path"
	"strings"
)

const maxShellWords = 100_000

// commands splits shell text into simple commands, each a list of words. It
// is a tolerant reader: quotes are removed, $( ), backticks, pipes and
// command separators start a new command, and nothing is expanded or run.
func commands(text string) [][]string {
	text = strings.ReplaceAll(text, "\\\r\n", " ")
	text = strings.ReplaceAll(text, "\\\n", " ")
	var (
		out   [][]string
		cur   []string
		word  strings.Builder
		inW   bool
		quote byte
		count int
	)
	endWord := func() {
		if inW {
			cur = append(cur, word.String())
			word.Reset()
			inW = false
			count++
		}
	}
	endCmd := func() {
		endWord()
		if len(cur) > 0 {
			out = append(out, cur)
			cur = nil
		}
	}
	for i := 0; i < len(text) && count < maxShellWords; i++ {
		c := text[i]
		if quote != 0 {
			switch {
			case c == quote:
				quote = 0
			case quote == '"' && c == '\\' && i+1 < len(text):
				i++
				word.WriteByte(text[i])
			case quote == '"' && c == '$' && i+1 < len(text) && text[i+1] == '(':
				// a command inside double quotes still runs
				endCmd()
				quote = 0
				i++
			default:
				word.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote, inW = c, true
		case '\\':
			if i+1 < len(text) {
				i++
				word.WriteByte(text[i])
				inW = true
			}
		case ' ', '\t':
			endWord()
		case '\n', '\r', ';', '&', '|', '(', ')', '`', '{', '}':
			endCmd()
		case '#':
			if inW {
				word.WriteByte(c)
				continue
			}
			for i < len(text) && text[i] != '\n' {
				i++
			}
			endCmd()
		case '$':
			if i+1 < len(text) && text[i+1] == '(' {
				endCmd()
				i++
				continue
			}
			word.WriteByte(c)
			inW = true
		default:
			word.WriteByte(c)
			inW = true
		}
	}
	endCmd()
	return out
}

var wrappers = map[string]bool{"sudo": true, "env": true, "exec": true, "time": true, "nohup": true, "command": true,
	"nice": true, "stdbuf": true, "xargs": true, "timeout": true, "then": true, "do": true, "else": true, "!": true}

// strip removes leading variable assignments, wrappers and their flags.
func strip(ws []string) []string {
	for len(ws) > 0 {
		w := ws[0]
		switch {
		case strings.HasPrefix(w, "-"):
		case wrappers[path.Base(w)]:
			if path.Base(w) == "timeout" && len(ws) > 1 && !strings.HasPrefix(ws[1], "-") {
				ws = ws[1:]
			}
		case assignment(w):
		default:
			return ws
		}
		ws = ws[1:]
	}
	return ws
}

func assignment(w string) bool {
	k, _, ok := strings.Cut(w, "=")
	return ok && isIdent(k) && !strings.Contains(k, "-")
}

type cliMatch struct{ tool, version string }

// runners start a package by name: npx PKG, uvx PKG, pnpm dlx PKG, ...
var runners = map[string]int{"npx": 1, "bunx": 1, "pnpx": 1, "uvx": 1}
var runnerVerbs = map[string]string{"pnpm": "dlx", "yarn": "dlx", "npm": "exec", "pipx": "run", "bun": "x"}

// valueFlags take the next word as their value.
var valueFlags = map[string]bool{"-p": true, "--package": true, "--from": true, "-c": true, "--call": true,
	"--python": true, "--with": true}

// agentCommands finds the catalogued agent CLIs a run: script starts.
func (s *scanner) agentCommands(text string) []cliMatch {
	var out []cliMatch
	for _, cmd := range commands(text) {
		ws := strip(cmd)
		if len(ws) == 0 {
			continue
		}
		name := path.Base(ws[0])
		name = strings.TrimSuffix(name, ".exe")
		var pkgs []string
		if runners[name] == 1 {
			pkgs = packageArgs(ws[1:])
		} else if verb, ok := runnerVerbs[name]; ok && len(ws) > 1 && ws[1] == verb {
			pkgs = packageArgs(ws[2:])
		} else if name == "uv" && len(ws) > 2 && ws[1] == "tool" && ws[2] == "run" {
			pkgs = packageArgs(ws[3:])
		}
		if m, ok := s.cli(name, ""); ok && len(pkgs) == 0 {
			out = append(out, m)
		}
		for _, p := range pkgs {
			pn, ver := splitSpec(p)
			if m, ok := s.cli(pn, ver); ok {
				out = append(out, m)
				break
			}
		}
	}
	return out
}

// packageArgs gives the package named after a runner, and any named with
// --package or --from.
func packageArgs(ws []string) []string {
	var out []string
	for i := 0; i < len(ws); i++ {
		w := ws[i]
		if w == "--" {
			continue
		}
		if k, v, ok := strings.Cut(w, "="); ok && (k == "--package" || k == "--from") {
			out = append(out, v)
			continue
		}
		if valueFlags[w] {
			if i+1 < len(ws) && (w == "-p" || w == "--package" || w == "--from") {
				out = append(out, ws[i+1])
			}
			i++
			continue
		}
		if strings.HasPrefix(w, "-") {
			continue
		}
		return append(out, w)
	}
	return out
}

// splitSpec splits "name@version" or "name==version" into its parts.
func splitSpec(spec string) (string, string) {
	if i := strings.IndexAny(spec, "=<>~!"); i > 0 {
		return spec[:i], strings.TrimLeft(spec[i:], "=<>~!")
	}
	at := strings.IndexByte(spec, '@')
	if at == 0 {
		at = strings.IndexByte(spec[1:], '@')
		if at >= 0 {
			at++
		}
	}
	if at > 0 {
		return spec[:at], spec[at+1:]
	}
	return spec, ""
}

func (s *scanner) cli(name, version string) (cliMatch, bool) {
	for _, c := range s.cat.AgentCLIs {
		if strings.EqualFold(c.Pattern, name) {
			t := c.Tool
			if t == "" {
				t = c.Pattern
			}
			return cliMatch{t, version}, true
		}
	}
	return cliMatch{}, false
}
