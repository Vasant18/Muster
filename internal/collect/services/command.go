package services

import (
	"slices"
	"strings"
	"unicode"

	"github.com/Vasant18/muster/internal/model"
)

// hit is an agent a command runs, with the words that follow it.
type hit struct {
	tool string
	kind model.AgentKind
	args []string
}

var (
	// wrappers run the command that follows them.
	wrappers = []string{"env", "exec", "nohup", "nice", "ionice", "sudo", "doas", "su", "runuser", "gosu", "setsid",
		"stdbuf", "timeout", "flock", "chronic", "tini", "dumb-init", "caffeinate", "systemd-inhibit", "xvfb-run",
		"if", "then", "else", "while", "until", "do", "!", "{"}
	shells       = []string{"sh", "bash", "zsh", "dash", "ksh", "fish"}
	containers   = []string{"docker", "podman", "nerdctl"}
	runners      = []string{"npx", "bunx", "pnpx", "uvx", "npm", "pnpm", "yarn", "bun", "pipx", "uv"}
	interpreters = []string{"node", "nodejs", "deno", "python", "python3"}

	subcommands = []string{"exec", "dlx", "x", "run", "tool"}
	valueFlags  = []string{"--python", "--registry", "--with", "--prefix", "--cache", "--index-url", "--node-options",
		"--workspace", "-w"}
)

const maxShellDepth = 3

// words splits a line the way a shell would; with ops, shell operators end a
// command.
func words(s string, ops bool) [][]string {
	var out [][]string
	var cmd []string
	var w strings.Builder
	in, quote, escaped := false, rune(0), false
	end := func() {
		if in {
			cmd = append(cmd, w.String())
			w.Reset()
			in = false
		}
	}
	next := func() {
		end()
		if len(cmd) > 0 {
			out = append(out, cmd)
			cmd = nil
		}
	}
	for _, r := range s {
		switch {
		case escaped:
			w.WriteRune(r)
			in, escaped = true, false
		case r == '\\' && quote != '\'':
			escaped = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				w.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, in = r, true
		case ops && (r == ';' || r == '|' || r == '&' || r == '\n' || r == '(' || r == ')'):
			next()
		case unicode.IsSpace(r):
			end()
		default:
			w.WriteRune(r)
			in = true
		}
	}
	next()
	return out
}

func base(w string) string {
	return strings.ToLower(w[strings.LastIndexByte(w, '/')+1:])
}

func assignment(w string) bool {
	k, _, ok := strings.Cut(w, "=")
	return ok && k != "" && !strings.ContainsAny(k, "-/ ")
}

// delegates reports a program that runs what its arguments name.
func delegates(p string) bool {
	return slices.Contains(shells, p) || slices.Contains(containers, p) || slices.Contains(runners, p) ||
		slices.Contains(interpreters, p) || strings.HasPrefix(p, "python3.")
}

// command finds the agents one command line runs. variable reports a program
// that is only known at start-up.
func (f *file) command(argv []string) (hits []hit, variable bool) {
	if n := len(argv) - maxWords; n > 0 {
		f.over[reasonWords] += n
		argv = argv[:maxWords]
	}
	hits = f.match(argv, 0)
	for len(argv) > 0 && (assignment(argv[0]) || strings.HasPrefix(argv[0], "-") || slices.Contains(wrappers, base(argv[0]))) {
		argv = argv[1:]
	}
	return hits, len(hits) == 0 && len(argv) > 0 && strings.Contains(base(argv[0]), "$")
}

func (f *file) match(argv []string, depth int) []hit {
	for len(argv) > 0 && assignment(argv[0]) {
		argv = argv[1:]
	}
	if len(argv) == 0 {
		return nil
	}
	if !slices.Contains(wrappers, base(argv[0])) {
		return f.program(argv, depth)
	}
	// The wrapper's own flags and operands are not modelled: the first later
	// word that runs an agent is taken.
	tried := 0
	for i := 1; i < len(argv); i++ {
		w := argv[i]
		if strings.HasPrefix(w, "-") || assignment(w) || slices.Contains(wrappers, base(w)) {
			continue
		}
		// Following each of these costs the rest of the line.
		if delegates(base(w)) {
			if tried++; tried > maxDelegate {
				f.over[reasonWords]++
				continue
			}
		}
		if h := f.program(argv[i:], depth); len(h) > 0 {
			return h
		}
	}
	return nil
}

func (f *file) program(argv []string, depth int) []hit {
	p, args := base(argv[0]), argv[1:]
	if h, ok := f.cli(p, args); ok {
		return []hit{h}
	}
	if h, ok := f.module(argv[0], args); ok {
		return []hit{h}
	}
	switch {
	case slices.Contains(shells, p):
		return f.shell(args, depth)
	case slices.Contains(containers, p):
		return f.container(args, depth)
	case slices.Contains(runners, p):
		return f.runner(args)
	case slices.Contains(interpreters, p) || strings.HasPrefix(p, "python3."):
		for i, w := range args {
			if w == "-m" && i+1 < len(args) {
				if h, ok := f.cli(args[i+1], args[i+2:]); ok {
					return []hit{h}
				}
			}
			if h, ok := f.module(w, args[i+1:]); ok {
				return []hit{h}
			}
		}
	}
	return nil
}

func (f *file) shell(args []string, depth int) []hit {
	for i, w := range args {
		if !strings.HasPrefix(w, "-") || strings.HasPrefix(w, "--") || !strings.Contains(w, "c") {
			continue
		}
		if i+1 >= len(args) {
			return nil
		}
		if depth >= maxShellDepth {
			f.over[reasonShells]++
			return nil
		}
		var out []hit
		for _, c := range words(args[i+1], true) {
			if n := len(c) - maxWords; n > 0 {
				f.over[reasonWords] += n
				c = c[:maxWords]
			}
			out = append(out, f.match(c, depth+1)...)
		}
		return out
	}
	return nil
}

func (f *file) container(args []string, depth int) []hit {
	for i, w := range args {
		if f.in.Catalog == nil {
			break
		}
		if img, ok := f.in.Catalog.MatchImage(w); ok {
			return []hit{{img.Tool, img.Kind, args[i+1:]}}
		}
	}
	for i, w := range args {
		if v, ok := strings.CutPrefix(w, "--entrypoint="); ok {
			w = v
		} else if i == 0 || args[i-1] != "--entrypoint" {
			if slices.Contains(runners, base(w)) {
				return f.runner(args[i+1:])
			}
			continue
		}
		if h, ok := f.cli(base(w), args[i+1:]); ok {
			return []hit{h}
		}
	}
	return nil
}

// runner reads the package a package runner is asked to run.
func (f *file) runner(args []string) []hit {
	pkg := func(spec string, rest []string) (hit, bool) {
		if i := strings.IndexAny(spec, "=<>~![ "); i > 0 {
			spec = spec[:i]
		}
		if i := strings.LastIndexByte(spec, '@'); i > 0 {
			spec = spec[:i]
		}
		return f.cli(spec, rest)
	}
	for i := 0; i < len(args); i++ {
		w := args[i]
		k, v, eq := strings.Cut(w, "=")
		switch {
		case eq && (k == "--package" || k == "--from"):
			if h, ok := pkg(v, args[i+1:]); ok {
				return []hit{h}
			}
		case (w == "-p" || w == "--package" || w == "--from") && i+1 < len(args):
			i++
			if h, ok := pkg(args[i], args[i+1:]); ok {
				return []hit{h}
			}
		case slices.Contains(valueFlags, w):
			i++
		case strings.HasPrefix(w, "-") || slices.Contains(subcommands, w):
		default:
			if h, ok := pkg(w, args[i+1:]); ok {
				return []hit{h}
			}
			if h, ok := f.module(w, args[i+1:]); ok {
				return []hit{h}
			}
			return nil
		}
	}
	return nil
}

func (f *file) cli(name string, args []string) (hit, bool) {
	if f.in.Catalog == nil {
		return hit{}, false
	}
	for _, c := range f.in.Catalog.AgentCLIs {
		if strings.EqualFold(c.Pattern, name) {
			tool := c.Tool
			if tool == "" {
				tool = c.Pattern
			}
			return hit{tool, model.LocalAssistant, args}, true
		}
	}
	return hit{}, false
}

// module matches a script inside an installed package.
func (f *file) module(path string, args []string) (hit, bool) {
	if f.in.Catalog == nil || !strings.Contains(path, "node_modules/") {
		return hit{}, false
	}
	for _, c := range f.in.Catalog.AgentCLIs {
		if strings.Contains(path, "node_modules/"+c.Pattern+"/") {
			return f.cli(c.Pattern, args)
		}
	}
	return hit{}, false
}

// modeValues lists the known values of each mode, the riskier later.
var modeValues = map[string][]string{
	model.ModePermission: {"plan", "dontAsk", "default", "acceptEdits", "auto_edit", "auto", "bypassPermissions", "yolo"},
	model.ModeSandbox:    {"read-only", "workspace-write", "danger-full-access"},
	model.ModeApproval:   {"untrusted", "on-request", "on-failure", "never"},
}

func risk(mode, v string) int { return slices.Index(modeValues[mode], v) }

// modesOf reads the switches that change what an agent may do without asking.
func modesOf(tool string, args []string) (map[string]string, bool) {
	out, unknown := map[string]string{}, false
	set := func(k, v string) {
		if !slices.Contains(modeValues[k], v) {
			unknown = true
		} else if risk(k, v) > risk(k, out[k]) {
			out[k] = v
		}
	}
	codex := tool == "codex"
	for i, w := range args {
		k, v, eq := strings.Cut(w, "=")
		if !eq && i+1 < len(args) {
			v = args[i+1]
		}
		switch {
		case k == "--dangerously-skip-permissions":
			set(model.ModePermission, "bypassPermissions")
		case k == "--permission-mode" || k == "--approval-mode":
			set(model.ModePermission, v)
		case k == "--dangerously-bypass-approvals-and-sandbox" || k == "--yolo" && codex:
			set(model.ModeSandbox, "danger-full-access")
			set(model.ModeApproval, "never")
			if k == "--yolo" {
				set(model.ModePermission, "yolo")
			}
		case k == "--yolo":
			set(model.ModePermission, "yolo")
		case codex && (k == "--sandbox" || k == "-s"):
			set(model.ModeSandbox, v)
		case codex && (k == "--ask-for-approval" || k == "-a"):
			set(model.ModeApproval, v)
		}
	}
	return out, unknown
}
