package repo

import (
	"bufio"
	"bytes"
	"path"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

type eco uint8

const (
	pypi eco = iota + 1
	npm
	gomod
)

// dep is one package a manifest, lock file or Dockerfile names.
type dep struct {
	eco  eco
	name string // normalised: PEP 503 for PyPI, lower case for npm
	at
}

func pypiName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	sep := false
	for _, r := range s {
		if r == '-' || r == '_' || r == '.' {
			sep = true
			continue
		}
		if sep && b.Len() > 0 {
			b.WriteByte('-')
		}
		sep = false
		b.WriteRune(r)
	}
	return b.String()
}

// pep508 reads the project name at the start of a requirement.
func pep508(s string) string {
	s = strings.TrimSpace(s)
	e := 0
	for e < len(s) && (identByte(s[e]) || s[e] == '-' || s[e] == '.') {
		e++
	}
	return pypiName(s[:e])
}

func npmName(spec string) string {
	n, _ := splitSpec(strings.TrimSpace(spec))
	return strings.ToLower(n)
}

func (s *scanner) dependencies(manifests, locks, dockers []*File) []dep {
	var out []dep
	add := func(e eco, name string, a at) {
		if name != "" {
			out = append(out, dep{e, name, a})
		}
	}
	for _, f := range manifests {
		if len(f.Data) > Manifest.Limit() {
			s.tooLarge(f, "manifest")
			continue
		}
		switch base := path.Base(f.Path); {
		case base == "package.json":
			t, src := s.parsed(f, parse.JSON, parse.ConfigLimits(s.in.Clock))
			if t == nil {
				continue
			}
			for _, k := range []string{"dependencies", "devDependencies", "peerDependencies", "optionalDependencies"} {
				for _, de := range entries(t.Root, k) {
					if de.Value == nil {
						continue
					}
					for _, e := range de.Value.Entries {
						add(npm, strings.ToLower(e.Key), at{src, f.Path, ref{e.Line, ptrJoin(ptrJoin("", de.Key), e.Key)}})
					}
				}
			}
		case base == "pyproject.toml" || base == "Pipfile":
			t, src := s.parsed(f, parse.TOML, parse.ConfigLimits(s.in.Clock))
			if t == nil {
				continue
			}
			t.Root.Walk(func(p string, n *parse.Node) bool {
				for _, d := range pyprojectDeps(p, n) {
					add(pypi, d.name, at{src, f.Path, ref{d.line, d.ptr}})
				}
				return true
			})
		case base == "go.mod":
			src := s.source(f, "go.mod", model.ParseOK)
			lines(f.Data, func(n int, l string) {
				l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "require"))
				if fs := strings.Fields(l); len(fs) >= 2 && strings.Contains(fs[0], ".") && strings.HasPrefix(fs[1], "v") {
					add(gomod, fs[0], at{src, f.Path, ref{n, ""}})
				}
			})
		default:
			src := s.source(f, "requirements", model.ParseOK)
			lines(f.Data, func(n int, l string) {
				l, _, _ = strings.Cut(l, " #")
				if l = strings.TrimSpace(l); l == "" || l[0] == '#' || l[0] == '-' {
					return
				}
				add(pypi, pep508(l), at{src, f.Path, ref{n, ""}})
			})
		}
	}
	for _, f := range locks {
		if len(f.Data) > Lock.Limit() {
			s.tooLarge(f, "lock")
			continue
		}
		src := s.source(f, "lock", model.ParseOK)
		for _, d := range lockPackages(path.Base(f.Path), f.Data) {
			add(d.eco, d.name, at{src, f.Path, ref{d.line, ""}})
		}
	}
	for _, f := range dockers {
		if len(f.Data) > Dockerfile.Limit() {
			s.tooLarge(f, "dockerfile")
			continue
		}
		src := s.source(f, "dockerfile", model.ParseOK)
		for _, run := range dockerRuns(f.Data) {
			for _, cmd := range commands(run.text) {
				for _, d := range installs(strip(cmd)) {
					add(d.eco, d.name, at{src, f.Path, ref{run.line, ""}})
				}
			}
		}
	}
	return out
}

type named struct {
	eco  eco
	name string
	line int
	ptr  string
}

// pyprojectDeps reads the dependency lists of pyproject.toml and Pipfile.
func pyprojectDeps(p string, n *parse.Node) []named {
	var out []named
	switch {
	case n.Kind == parse.List && (p == "/project/dependencies" || strings.HasPrefix(p, "/project/optional-dependencies/") ||
		strings.HasPrefix(p, "/dependency-groups/") || p == "/tool/uv/dev-dependencies" || strings.HasPrefix(p, "/tool/pdm/dev-dependencies/")):
		for i, it := range n.Items {
			if v, ok := scalar(it); ok {
				out = append(out, named{pypi, pep508(v), it.Line, p + "/" + strconv.Itoa(i)})
			}
		}
	case n.Kind == parse.Map && (p == "/tool/poetry/dependencies" || p == "/tool/poetry/dev-dependencies" ||
		strings.HasPrefix(p, "/tool/poetry/group/") && strings.HasSuffix(p, "/dependencies") || p == "/packages" || p == "/dev-packages"):
		for _, e := range n.Entries {
			if !strings.EqualFold(e.Key, "python") {
				out = append(out, named{pypi, pypiName(e.Key), e.Line, ptrJoin(p, e.Key)})
			}
		}
	}
	return out
}

// lines calls fn with each line and its number.
func lines(data []byte, fn func(int, string)) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		fn(n, sc.Text())
	}
}

// lockPackages reads package names, and only names, from a lock file, line by
// line.
func lockPackages(base string, data []byte) []named {
	var out []named
	add := func(e eco, n string, line int) {
		if n != "" {
			out = append(out, named{e, n, line, ""})
		}
	}
	inPkg := false
	lines(data, func(n int, l string) {
		t := strings.TrimSpace(l)
		switch base {
		case "package-lock.json", "npm-shrinkwrap.json":
			if i := strings.LastIndex(t, "node_modules/"); i >= 0 && strings.HasPrefix(t, "\"") {
				name, _, _ := strings.Cut(t[i+len("node_modules/"):], "\"")
				add(npm, strings.ToLower(name), n)
			}
		case "yarn.lock":
			if l != "" && l[0] != ' ' && l[0] != '#' && strings.HasSuffix(t, ":") {
				first, _, _ := strings.Cut(strings.TrimSuffix(t, ":"), ",")
				add(npm, npmName(strings.Trim(first, "\"")), n)
			}
		case "pnpm-lock.yaml":
			if strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") && strings.HasSuffix(t, ":") {
				k := strings.Trim(strings.TrimSuffix(t, ":"), "'\"")
				k = strings.TrimPrefix(k, "/")
				if name, _ := splitSpec(k); name != k {
					add(npm, strings.ToLower(name), n)
				} else if i := strings.LastIndexByte(k, '/'); i > 0 {
					add(npm, strings.ToLower(k[:i]), n)
				}
			}
		case "poetry.lock", "uv.lock":
			if t == "[[package]]" {
				inPkg = true
			} else if inPkg && strings.HasPrefix(t, "name") {
				if _, v, ok := strings.Cut(t, "="); ok {
					add(pypi, pypiName(strings.Trim(strings.TrimSpace(v), "\"'")), n)
				}
				inPkg = false
			}
		case "Pipfile.lock":
			if strings.HasPrefix(l, "        \"") && !strings.HasPrefix(l, "         ") && strings.HasSuffix(t, "{") {
				k, _, _ := strings.Cut(strings.TrimPrefix(t, "\""), "\"")
				add(pypi, pypiName(k), n)
			}
		case "go.sum":
			if fs := strings.Fields(t); len(fs) >= 2 {
				add(gomod, fs[0], n)
			}
		}
	})
	return out
}

type runLine struct {
	text string
	line int
}

// dockerRuns gives each RUN instruction's shell text, continuations joined.
func dockerRuns(data []byte) []runLine {
	var out []runLine
	var cur *runLine
	lines(data, func(n int, l string) {
		t := strings.TrimSpace(l)
		if cur == nil {
			if len(t) < 4 || !strings.EqualFold(t[:4], "run ") {
				return
			}
			out = append(out, runLine{line: n})
			cur = &out[len(out)-1]
			t = t[4:]
		}
		if c, ok := strings.CutSuffix(t, "\\"); ok {
			cur.text += c + " "
			return
		}
		cur.text += t
		cur = nil
	})
	return out
}

// installs reads the packages one install command names.
func installs(ws []string) []named {
	if len(ws) < 2 {
		return nil
	}
	tool := path.Base(ws[0])
	var e eco
	var rest []string
	switch {
	case (tool == "pip" || tool == "pip3") && ws[1] == "install":
		e, rest = pypi, ws[2:]
	case strings.HasPrefix(tool, "python") && len(ws) > 3 && ws[1] == "-m" && ws[2] == "pip" && ws[3] == "install":
		e, rest = pypi, ws[4:]
	case tool == "uv" && len(ws) > 2 && ws[1] == "pip" && ws[2] == "install":
		e, rest = pypi, ws[3:]
	case (tool == "uv" || tool == "poetry") && ws[1] == "add":
		e, rest = pypi, ws[2:]
	case (tool == "npm" || tool == "pnpm" || tool == "bun") && (ws[1] == "install" || ws[1] == "i" || ws[1] == "add"),
		tool == "yarn" && (ws[1] == "add" || len(ws) > 2 && ws[1] == "global" && ws[2] == "add"):
		e, rest = npm, ws[2:]
	case tool == "go" && (ws[1] == "install" || ws[1] == "get"):
		e, rest = gomod, ws[2:]
	default:
		return nil
	}
	var out []named
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		switch {
		case w == "-r" || w == "-c" || w == "-e" || w == "-i" || w == "-f" || w == "-t" || w == "--index-url" ||
			w == "--extra-index-url" || w == "--requirement" || w == "--constraint" || w == "--target" || w == "--prefix":
			i++
		case strings.HasPrefix(w, "-") || w == "add":
		case e == pypi:
			out = append(out, named{pypi, pep508(w), 0, ""})
		case e == npm:
			out = append(out, named{npm, npmName(w), 0, ""})
		default:
			n, _, _ := strings.Cut(w, "@")
			out = append(out, named{gomod, n, 0, ""})
		}
	}
	return out
}
