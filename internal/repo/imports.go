package repo

import (
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

type lang uint8

const (
	python lang = iota + 1
	script
	golang
)

// imp is one module a source file imports.
type imp struct {
	lang   lang
	module string
	f      *File
	line   int
}

func langOf(p string) lang {
	switch path.Ext(p) {
	case ".py":
		return python
	case ".go":
		return golang
	}
	return script
}

// imports reads the imports of at most MaxCodeFiles source files. Code is
// tokenised, never imported or run; a file is read up to CodeBytes.
func (s *scanner) imports(fs []*File) []imp {
	var out []imp
	for i, f := range fs {
		if i == MaxCodeFiles {
			s.notes = append(s.notes, model.Note{Rule: "MS-902", Reason: "too-large", Path: model.T(f.Path),
				Message: model.T("more than 5,000 source files; the rest were not read for imports")})
			break
		}
		data := f.Data
		if len(data) > CodeBytes {
			data = data[:CodeBytes]
		}
		var mods []lineMod
		switch langOf(f.Path) {
		case python:
			mods = pythonImports(string(data))
		case golang:
			mods = goImports(data)
		default:
			mods = scriptImports(string(data))
		}
		for _, m := range mods {
			out = append(out, imp{langOf(f.Path), m.mod, f, m.line})
		}
	}
	return out
}

type lineMod struct {
	mod  string
	line int
}

// pythonImports reads "import a.b", "from a.b import c" and literal
// importlib.import_module("a") and __import__("a") calls.
func pythonImports(src string) []lineMod {
	var out []lineMod
	var triple string
	for n, l := range strings.Split(src, "\n") {
		line := n + 1
		if triple != "" {
			i := strings.Index(l, triple)
			if i < 0 {
				continue
			}
			l, triple = l[i+3:], ""
		}
		for _, q := range []string{`"""`, `'''`} {
			if strings.Count(l, q)%2 == 1 {
				triple = q
				l = l[:strings.Index(l, q)]
			}
		}
		for _, stmt := range strings.Split(l, ";") {
			stmt = strings.TrimSpace(stmt)
			if rest, ok := strings.CutPrefix(stmt, "import "); ok {
				for _, part := range strings.Split(rest, ",") {
					if fs := strings.Fields(part); len(fs) > 0 {
						out = append(out, lineMod{strings.Trim(fs[0], "()"), line})
					}
				}
			} else if rest, ok := strings.CutPrefix(stmt, "from "); ok {
				if fs := strings.Fields(rest); len(fs) > 1 && fs[1] == "import" && !strings.HasPrefix(fs[0], ".") {
					out = append(out, lineMod{fs[0], line})
				}
			}
			for _, call := range []string{"import_module(", "__import__("} {
				if i := strings.Index(stmt, call); i >= 0 {
					if m, ok := quoted(stmt[i+len(call):]); ok {
						out = append(out, lineMod{m, line})
					}
				}
			}
		}
	}
	return out
}

func quoted(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s[0] != '"' && s[0] != '\'' {
		return "", false
	}
	e := strings.IndexByte(s[1:], s[0])
	if e < 0 {
		return "", false
	}
	return s[1 : 1+e], true
}

// scriptImports reads JavaScript and TypeScript imports: import ... from
// "x", import "x", import("x"), require("x"), export ... from "x". Comments
// and the text of other strings are skipped.
func scriptImports(src string) []lineMod {
	var out []lineMod
	type tok struct {
		s    string
		str  bool
		line int
	}
	var prev [3]tok
	push := func(t tok) {
		prev[0], prev[1], prev[2] = prev[1], prev[2], t
		if !t.str {
			return
		}
		switch {
		case prev[1].s == "from" && !prev[1].str, prev[1].s == "import" && !prev[1].str,
			prev[1].s == "(" && (prev[0].s == "require" || prev[0].s == "import") && !prev[0].str:
			out = append(out, lineMod{t.s, t.line})
		}
	}
	line := 1
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\n':
			line++
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			line++
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			e := strings.Index(src[i+2:], "*/")
			if e < 0 {
				return out
			}
			line += strings.Count(src[i:i+2+e], "\n")
			i += e + 3
		case c == '"' || c == '\'' || c == '`':
			start, sl := i+1, line
			for i++; i < len(src) && src[i] != c; i++ {
				if src[i] == '\\' {
					i++
				} else if src[i] == '\n' {
					line++
				}
			}
			if i > len(src) {
				i = len(src)
			}
			push(tok{src[start:i], true, sl})
		case identByte(c) || c == '$':
			e := i
			for e < len(src) && (identByte(src[e]) || src[e] == '$') {
				e++
			}
			push(tok{src[i:e], false, line})
			i = e - 1
		case c == '(':
			push(tok{"(", false, line})
		case c == ' ' || c == '\t' || c == '\r':
		default:
			push(tok{string(c), false, line})
		}
	}
	return out
}

// goImports reads a Go file's import block with the standard parser, which
// stops after the imports.
func goImports(src []byte) []lineMod {
	fset := token.NewFileSet()
	f, _ := parser.ParseFile(fset, "", src, parser.ImportsOnly|parser.SkipObjectResolution)
	if f == nil {
		return nil
	}
	var out []lineMod
	for _, is := range f.Imports {
		if p, err := strconv.Unquote(is.Path.Value); err == nil {
			out = append(out, lineMod{p, fset.Position(is.Pos()).Line})
		}
	}
	return out
}

// jsPackage gives the package an import specifier names, or "" for a
// relative or built-in one.
func jsPackage(spec string) string {
	if spec == "" || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.Contains(spec, ":") {
		return ""
	}
	parts := strings.Split(spec, "/")
	if strings.HasPrefix(spec, "@") && len(parts) > 1 {
		return strings.ToLower(parts[0] + "/" + parts[1])
	}
	return strings.ToLower(parts[0])
}

// goPath reports whether a catalogue import names a Go module path.
func goPath(s string) bool {
	first, _, ok := strings.Cut(s, "/")
	return ok && strings.Contains(first, ".")
}

func underPath(p, prefix string) bool { return p == prefix || strings.HasPrefix(p, prefix+"/") }

// frameworkDep reports whether a dependency is one of fw's packages.
func frameworkDep(fw catalog.Framework, d dep) bool {
	switch d.eco {
	case pypi:
		for _, n := range fw.PyPI {
			if pypiName(n) == d.name {
				return true
			}
		}
	case npm:
		for _, n := range fw.NPM {
			if strings.EqualFold(n, d.name) {
				return true
			}
		}
	case gomod:
		for _, n := range fw.Imports {
			if goPath(n) && (underPath(d.name, n) || underPath(n, d.name)) {
				return true
			}
		}
	}
	return false
}

// frameworkImport reports whether an import is one of fw's modules.
func frameworkImport(fw catalog.Framework, i imp) bool {
	switch i.lang {
	case python:
		for _, n := range fw.Imports {
			if !goPath(n) && !strings.HasPrefix(n, "@") && (i.module == n || strings.HasPrefix(i.module, n+".")) {
				return true
			}
		}
	case script:
		pkg := jsPackage(i.module)
		if pkg == "" {
			return false
		}
		for _, n := range fw.NPM {
			if strings.EqualFold(n, pkg) {
				return true
			}
		}
	case golang:
		for _, n := range fw.Imports {
			if goPath(n) && underPath(i.module, n) {
				return true
			}
		}
	}
	return false
}

// frameworks writes one framework-app record per framework the repository
// depends on or imports: declared when both, inferred when one.
func (s *scanner) frameworks(deps []dep, imps []imp) {
	for _, fw := range s.cat.Frameworks {
		var evs []model.Evidence
		hasDep, hasImp := false, false
		for _, d := range deps {
			if frameworkDep(fw, d) {
				hasDep = true
				evs = addEvidence(evs, s.ev(d.src, d.path, d.line, d.ptr))
			}
		}
		for _, i := range imps {
			if frameworkImport(fw, i) {
				hasImp = true
				if len(evs) < maxEvidence {
					evs = addEvidence(evs, s.ev(s.source(i.f, "code", model.ParseOK), i.f.Path, i.line, ""))
				}
			}
		}
		if !hasDep && !hasImp {
			continue
		}
		conf := model.Inferred
		if hasDep && hasImp {
			conf = model.Declared
		}
		s.recs = append(s.recs, &model.Agent{
			Common: model.Common{ID: model.AgentID(s.in.Tenant, s.in.Host, fw.Name, "", s.in.Repo), Kind: model.KindAgent,
				Tenant: s.in.Tenant, Confidence: conf, Evidence: evs},
			Name: model.T(fw.Name), AgentKind: model.FrameworkApp, Tool: fw.Name, Host: s.in.Host,
			Registry: model.RegistryNotCompared,
		})
	}
}
