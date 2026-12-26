package services

import (
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

type directive struct {
	section, key, value string
	line                int
}

// readUnit splits a unit file into its settings, joining continued lines.
func readUnit(text string) []directive {
	var out []directive
	var joined strings.Builder
	section, start := "", 0
	flush := func() {
		l := joined.String()
		joined.Reset()
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			section = l[1 : len(l)-1]
			return
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			out = append(out, directive{section, strings.TrimSpace(k), strings.TrimSpace(v), start})
		}
	}
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && (l[0] == '#' || l[0] == ';') {
			continue
		}
		if joined.Len() == 0 {
			start = i + 1
		}
		if more, ok := strings.CutSuffix(l, `\`); ok {
			joined.WriteString(more + " ")
			continue
		}
		joined.WriteString(l)
		flush()
	}
	flush()
	return out
}

type unitCommand struct {
	hits []hit
	line int
	ptr  string
}

func (f *file) systemd() {
	f.format = "systemd"
	var cmds []unitCommand
	var vars []envVar
	var secrets, envFiles []directive
	ptrs := map[int]string{}
	count := map[string]int{}
	user, n := "", 0
	for _, d := range readUnit(string(f.in.Text)) {
		at := "/" + parse.EscapePointer(d.section) + "/" + parse.EscapePointer(d.key)
		i := count[at]
		count[at]++
		ptr := at + "/" + strconv.Itoa(i)
		switch {
		case d.key == "User" && d.section == "Service":
			user = d.value
		case d.key == "Environment":
			for _, c := range words(d.value, false) {
				for _, w := range c {
					k, v, ok := strings.Cut(w, "=")
					if _, hidden := mcpconf.FindPlaceholder(k); hidden {
						secrets = append(secrets, directive{d.section, d.key, w, d.line})
						ptrs[d.line] = ptr
					} else if ok {
						vars = append(vars, envVar{k, v, true, at + "/" + parse.EscapePointer(k), d.line})
					}
				}
			}
			continue
		case d.key == "EnvironmentFile" && d.value != "":
			envFiles = append(envFiles, d)
		case strings.HasPrefix(d.key, "Exec"):
			for _, argv := range words(d.value, true) {
				if n++; n > maxCommands {
					f.over[reasonCommands]++
					continue
				}
				hits, variable := f.command(execArgv(argv))
				if variable {
					f.note("MS-901", collect.ReasonUnknownValue, d.line, ptr, "the program is a variable")
				}
				if len(hits) > 0 {
					cmds = append(cmds, unitCommand{hits, d.line, ptr})
				}
			}
		}
		if _, ok := mcpconf.FindPlaceholder(d.value); ok {
			secrets = append(secrets, d)
			ptrs[d.line] = ptr
		}
	}
	if len(cmds) == 0 {
		return
	}

	system := f.in.File.Scope == "system"
	if !system {
		user = ""
	} else if user == "" {
		user = "root"
	}
	path := f.in.File.Path.Raw()
	label := strings.TrimSuffix(path[strings.LastIndexByte(path, '/')+1:], ".service")
	var services []*service
	for _, c := range cmds {
		for _, h := range c.hits {
			s := f.service(h, label, path, user, "")
			if s == nil {
				continue
			}
			f.flags(s, h.args, c.line, c.ptr)
			services = append(services, s)
		}
	}
	vars = f.capVars(vars)
	if n := len(secrets) - maxSecrets; n > 0 {
		f.over[reasonSecrets] += n
		secrets = secrets[:maxSecrets]
	}
	done := map[*service]bool{}
	for _, s := range services {
		if done[s] {
			continue
		}
		done[s] = true
		f.env(s, vars)
		for _, d := range secrets {
			p, _ := mcpconf.FindPlaceholder(d.value)
			f.add(mcpconf.Cred(s.ctx, model.PlaceConfigLiteral, ptrs[d.line], d.key, p, d.line))
		}
	}
	for _, d := range envFiles {
		f.note("", collect.ReasonLimits, d.line, "/Service/EnvironmentFile", "variables from an environment file are not read")
	}
}

// execArgv removes systemd's prefixes from the program; "@" also makes the
// next word the program's own name for itself.
func execArgv(argv []string) []string {
	p := strings.TrimLeft(argv[0], "-@:+!")
	prefix := argv[0][:len(argv[0])-len(p)]
	out := append([]string{p}, argv[1:]...)
	if strings.Contains(prefix, "@") && len(out) > 1 {
		out = append(out[:1], out[2:]...)
	}
	return out
}
