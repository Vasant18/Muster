package services

import (
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

type unitCommand struct {
	hits []hit
	line int
	ptr  string
}

func (f *file) systemd() {
	f.format = "systemd"
	var cmds []unitCommand
	var vars []envVar
	var secrets, envFiles []parse.Directive
	ptrs := map[int]string{}
	count := map[string]int{}
	user, n := "", 0
	for _, d := range parse.UnitDirectives(string(f.in.Text)) {
		at := "/" + parse.EscapePointer(d.Section) + "/" + parse.EscapePointer(d.Key)
		i := count[at]
		count[at]++
		ptr := at + "/" + strconv.Itoa(i)
		switch {
		case d.Key == "User" && d.Section == "Service":
			user = d.Value
		case d.Key == "Environment":
			for _, c := range parse.ShellWords(d.Value, false) {
				for _, w := range c {
					k, v, ok := strings.Cut(w, "=")
					if _, hidden := mcpconf.FindPlaceholder(k); hidden {
						secrets = append(secrets, parse.Directive{Section: d.Section, Key: d.Key, Value: w, Line: d.Line})
						ptrs[d.Line] = ptr
					} else if ok {
						vars = append(vars, envVar{k, v, true, at + "/" + parse.EscapePointer(k), d.Line})
					}
				}
			}
			continue
		case d.Key == "EnvironmentFile" && d.Value != "":
			envFiles = append(envFiles, d)
		case strings.HasPrefix(d.Key, "Exec"):
			for _, argv := range parse.ShellWords(d.Value, true) {
				if n++; n > maxCommands {
					f.over[reasonCommands]++
					continue
				}
				hits, variable := f.command(execArgv(argv))
				if variable {
					f.note("MS-901", collect.ReasonUnknownValue, d.Line, ptr, "the program is a variable")
				}
				if len(hits) > 0 {
					cmds = append(cmds, unitCommand{hits, d.Line, ptr})
				}
			}
		}
		if _, ok := mcpconf.FindPlaceholder(d.Value); ok {
			secrets = append(secrets, d)
			ptrs[d.Line] = ptr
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
			p, _ := mcpconf.FindPlaceholder(d.Value)
			f.add(mcpconf.Cred(s.ctx, model.PlaceConfigLiteral, ptrs[d.Line], d.Key, p, d.Line))
		}
	}
	for _, d := range envFiles {
		f.note("", collect.ReasonLimits, d.Line, "/Service/EnvironmentFile", "variables from an environment file are not read")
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
