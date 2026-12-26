package services

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

const (
	maxPlistDepth = 32
	maxPlistNodes = 100_000
)

var (
	errDepth  = errors.New("depth")
	errNodes  = errors.New("budget")
	errFormat = errors.New("syntax")
)

type plistReader struct {
	d     *xml.Decoder
	nodes int
}

// readPlist reads an XML property list into the parsers' tree. The reader
// expands no external or declared entity.
func readPlist(data []byte) (*parse.Node, error) {
	r := &plistReader{d: xml.NewDecoder(bytes.NewReader(data))}
	var root *parse.Node
	for {
		t, err := r.d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errFormat
		}
		s, ok := t.(xml.StartElement)
		if !ok || s.Name.Local == "plist" {
			continue
		}
		if root != nil {
			return nil, errFormat
		}
		if root, err = r.value(s, 0); err != nil {
			return nil, err
		}
	}
	if root == nil {
		return nil, errFormat
	}
	return root, nil
}

// child gives the next element inside the current one, nil at its end.
func (r *plistReader) child() (*xml.StartElement, error) {
	for {
		t, err := r.d.Token()
		if err != nil {
			return nil, errFormat
		}
		switch t := t.(type) {
		case xml.StartElement:
			return &t, nil
		case xml.EndElement:
			return nil, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return nil, errFormat
			}
		}
	}
}

func (r *plistReader) text() (string, error) {
	var b strings.Builder
	for {
		t, err := r.d.Token()
		if err != nil {
			return "", errFormat
		}
		switch t := t.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			return b.String(), nil
		case xml.StartElement:
			return "", errFormat
		}
	}
}

func (r *plistReader) value(s xml.StartElement, depth int) (*parse.Node, error) {
	if depth > maxPlistDepth {
		return nil, errDepth
	}
	if r.nodes++; r.nodes > maxPlistNodes {
		return nil, errNodes
	}
	line, col := r.d.InputPos()
	n := &parse.Node{Line: line, Col: col}
	switch s.Name.Local {
	case "dict":
		n.Kind = parse.Map
		for {
			c, err := r.child()
			if err != nil || c == nil {
				return n, err
			}
			if c.Name.Local != "key" {
				return nil, errFormat
			}
			e := parse.Entry{}
			e.Line, e.Col = r.d.InputPos()
			if e.Key, err = r.text(); err != nil {
				return nil, err
			}
			if c, err = r.child(); err != nil || c == nil {
				return nil, errFormat
			}
			if e.Value, err = r.value(*c, depth+1); err != nil {
				return nil, err
			}
			n.Entries = append(n.Entries, e)
		}
	case "array":
		n.Kind = parse.List
		for {
			c, err := r.child()
			if err != nil || c == nil {
				return n, err
			}
			v, err := r.value(*c, depth+1)
			if err != nil {
				return nil, err
			}
			n.Items = append(n.Items, v)
		}
	case "string", "data", "date":
		n.Kind = parse.String
	case "integer", "real":
		n.Kind = parse.Number
	case "true", "false":
		n.Kind, n.Value = parse.Bool, s.Name.Local
		_, err := r.text()
		return n, err
	default:
		return nil, errFormat
	}
	var err error
	n.Value, err = r.text()
	return n, err
}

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
	root, err := readPlist(f.in.Text)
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
			for _, argv := range words(n.Value, true) {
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
