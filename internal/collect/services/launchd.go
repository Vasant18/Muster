package services

import (
	"bytes"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// setting reads a top-level string, noting a value of another kind.
func (f *file) setting(root *parse.Node, key string) string {
	n := root.Get(key)
	if n == nil {
		return ""
	}
	if n.Kind != parse.String {
		f.shape(n.Line, "/"+key, "string")
		return ""
	}
	return n.Value
}

func (f *file) launchd() {
	f.format = "plist"
	if bytes.HasPrefix(f.in.Text, []byte("bplist")) {
		f.refuse("MS-900", "binary", 0)
		return
	}
	root, err := parse.PropertyList(f.in.Text)
	if err != nil {
		f.refuse("MS-900", err.Error(), 0)
		return
	}
	if root.Kind != parse.Map {
		f.shape(root.Line, "", "map")
		return
	}

	var argvs [][]string
	var lines []int
	var args []string
	for _, n := range root.All("ProgramArguments") {
		if n.Kind == parse.String {
			f.shape(n.Line, "/ProgramArguments", "list")
			for _, argv := range parse.ShellWords(n.Value, true) {
				argvs, lines = append(argvs, argv), append(lines, n.Line)
			}
			continue
		}
		args = f.argv(n, "/ProgramArguments")
		argvs, lines = append(argvs, args), append(lines, n.Line)
	}
	for _, n := range root.All("Program") {
		argv := f.scalars(n, "/Program")
		if len(args) > 1 {
			argv = append(argv, args[1:]...)
		}
		argvs, lines = append(argvs, argv), append(lines, n.Line)
	}

	path := f.in.File.Path.Raw()
	label := strings.TrimSuffix(path[strings.LastIndexByte(path, '/')+1:], ".plist")
	if s := f.setting(root, "Label"); s != "" {
		label = s
	}
	user := ""
	if f.in.File.Scope == "system" {
		user = "root"
		if s := f.setting(root, "UserName"); s != "" {
			user = s
		}
	}

	var services []*service
	for i, argv := range argvs {
		hits, variable := f.command(argv)
		if variable {
			f.note("MS-901", "unknown-value", lines[i], "/ProgramArguments", "the program is a variable")
		}
		for _, h := range hits {
			if s := f.service(h, label, path, user, ""); s != nil {
				f.flags(s, h.args, lines[i], "/ProgramArguments")
				services = append(services, s)
			}
		}
	}
	if len(services) == 0 {
		return
	}
	var vars []envVar
	for _, m := range root.All("EnvironmentVariables") {
		vars = append(vars, f.envMap(m, "/EnvironmentVariables")...)
	}
	vars = f.capVars(vars)
	done := map[*service]bool{}
	for _, s := range services {
		if !done[s] {
			done[s] = true
			f.env(s, vars)
			f.sweep(s, "", root)
		}
	}
}
