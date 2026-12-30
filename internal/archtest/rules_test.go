package archtest

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Layers, from the top: cmd may import anything below it; edge may import
// edge, core and base; core may import core and base; base may import only
// what baseAllowed lists. Test-only packages may be imported only by tests.
type layer int

const (
	unknownLayer layer = iota
	baseLayer
	coreLayer
	edgeLayer
	cmdLayer
	toolLayer // scripts: generators and the twin test, never in the binary
	testOnly
)

func (l layer) String() string {
	return [...]string{"unknown", "base", "core", "edge", "cmd", "tool", "test-only"}[l]
}

// layerOf places a package path relative to the module root.
func layerOf(rel string) layer {
	switch {
	case rel == "cmd/muster":
		return cmdLayer
	case rel == "scripts" || strings.HasPrefix(rel, "scripts/"):
		return toolLayer
	case rel == "internal/archtest" || strings.HasPrefix(rel, "internal/testkit/"):
		return testOnly
	}
	switch top, _, _ := strings.Cut(strings.TrimPrefix(rel, "internal/"), "/"); top {
	case "model", "safeout", "catalog", "clock":
		if strings.Contains(strings.TrimPrefix(rel, "internal/"), "/") {
			return unknownLayer
		}
		return baseLayer
	case "parse", "redact", "collect", "repo", "analysis", "census", "report", "export", "sim", "eval", "saas", "msp", "lowcode", "network", "brand", "cloud", "procs", "seal":
		return coreLayer
	case "walk", "bundle", "tenant", "store", "ingest", "watch":
		if strings.Contains(strings.TrimPrefix(rel, "internal/"), "/") {
			return unknownLayer
		}
		return edgeLayer
	}
	return unknownLayer
}

// baseAllowed lists the only internal imports a base package may have.
var baseAllowed = map[string][]string{
	"internal/model":   nil,
	"internal/clock":   nil,
	"internal/safeout": {"internal/model"},
	"internal/catalog": {"internal/model"},
}

// banned may not be in the binary's import graph, nor imported by any
// package of the module.
var banned = []string{"os/exec", "plugin", "net", "net/http", "net/rpc", "net/smtp", "crypto/tls", "syscall/js", "os/signal"}

// oneShot lists, per standard package, what a program that a scheduler starts
// may not call: waiting, and starting or replacing a process. Tools and tests
// are exempt.
var oneShot = map[string][]string{
	"time":    {"Sleep", "After", "AfterFunc", "Tick", "NewTimer", "NewTicker"},
	"os":      {"StartProcess"},
	"syscall": {"ForkExec", "StartProcess", "Exec", "Setsid"},
}

// isWatchFile says that a file belongs to `muster watch`, which must also
// have no loop without a condition and start no goroutine.
func isWatchFile(rel, name string) bool {
	return rel == "internal/watch" || (rel == "cmd/muster" && strings.HasPrefix(name, "watch"))
}

// kryptModule is the sibling product whose library packages the binary uses
// for sealed bundles.
const kryptModule = "github.com/Vasant18/krypt"

// kryptAllowed are the only packages of KRYPT the binary may reach: the four
// library packages and the encoding package they share. The rest of KRYPT
// (its server, store, vault, chain, certificates, key files and commands)
// reaches the network or the disk.
var kryptAllowed = []string{kryptModule + "/kem", kryptModule + "/sign", kryptModule + "/stream",
	kryptModule + "/suite", kryptModule + "/internal/wire"}

// kryptViolations lists each KRYPT package in a graph that is not allowed.
func kryptViolations(goos string, from map[string]edge) []string {
	var out []string
	for imp := range from {
		if (imp == kryptModule || strings.HasPrefix(imp, kryptModule+"/")) && !slices.Contains(kryptAllowed, imp) {
			out = append(out, fmt.Sprintf("binary (%s): KRYPT package %s is not one of the library packages: %s", goos, imp, chain(from, imp)))
		}
	}
	return out
}

// fileAccess may be imported only by cmd, edge and tool packages.
func fileAccess(imp string) bool {
	return imp == "os" || strings.HasPrefix(imp, "os/") || imp == "path/filepath" || imp == "syscall" ||
		strings.HasPrefix(imp, "syscall/")
}

// execTestDirs are the only places a _test.go file may import os/exec: the
// redaction twin test and the scripts.
var execTestDirs = []string{"internal/redact", "scripts"}

var targets = []struct{ goos, goarch string }{{"darwin", "arm64"}, {"linux", "amd64"}, {"windows", "amd64"}}

// module is one Go module checked by the rules.
type module struct {
	root string // directory holding go.mod
	path string // module path
	reqs map[string]string
}

func loadModule(root string) (*module, error) {
	f, err := os.Open(filepath.Join(root, "go.mod"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := &module{root: root, reqs: map[string]string{}}
	inReq := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		fields := strings.Fields(line)
		switch {
		case len(fields) == 2 && fields[0] == "module":
			m.path = fields[1]
		case line == "require (":
			inReq = true
		case inReq && line == ")":
			inReq = false
		case inReq && len(fields) >= 2:
			m.reqs[fields[0]] = fields[1]
		case len(fields) >= 3 && fields[0] == "require":
			m.reqs[fields[1]] = fields[2]
		}
	}
	if m.path == "" {
		return nil, fmt.Errorf("%s: no module line", root)
	}
	return m, sc.Err()
}

// Only this file may import unsafe: it asks Windows who owns an open file.
const unsafeDir, unsafeFile = "internal/walk", "internal/walk/owner_windows.go"

// pkg is a package of the module with its non-test files and imports.
type pkg struct {
	rel       string
	dir       string
	goFiles   []string
	imports   []string
	testFiles []string
	testImps  []string
}

// packages lists every package directory of the module (testdata, hidden and
// underscore directories excluded), for one target.
func (m *module) packages(ctxt build.Context) ([]pkg, error) {
	var out []pkg
	err := filepath.WalkDir(m.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		name := d.Name()
		if p != m.root && (name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "vendor") {
			return filepath.SkipDir
		}
		if p != m.root {
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
				return filepath.SkipDir
			}
		}
		bp, err := ctxt.ImportDir(p, build.ImportComment)
		if err != nil {
			if _, ok := err.(*build.NoGoError); ok {
				return nil
			}
			return fmt.Errorf("%s: %w", p, err)
		}
		rel, _ := filepath.Rel(m.root, p)
		out = append(out, pkg{
			rel: filepath.ToSlash(rel), dir: p,
			goFiles: slices.Concat(bp.GoFiles, bp.CgoFiles), imports: bp.Imports,
			testFiles: slices.Concat(bp.TestGoFiles, bp.XTestGoFiles), testImps: slices.Concat(bp.TestImports, bp.XTestImports),
		})
		return nil
	})
	return out, err
}

func targetContext(goos, goarch string) build.Context {
	c := build.Default
	c.GOOS, c.GOARCH, c.CgoEnabled = goos, goarch, false
	return c
}

// resolve finds the directory of an import path without starting the go
// command: the module itself, GOROOT (and its vendor tree), or the module
// cache for a required module.
func (m *module) resolve(ctxt build.Context, imp string) (dir string, std bool, err error) {
	if imp == m.path || strings.HasPrefix(imp, m.path+"/") {
		return filepath.Join(m.root, filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(imp, m.path), "/"))), false, nil
	}
	first, _, _ := strings.Cut(imp, "/")
	if !strings.Contains(first, ".") {
		for _, d := range []string{filepath.Join(ctxt.GOROOT, "src", imp), filepath.Join(ctxt.GOROOT, "src", "vendor", imp)} {
			if st, err := os.Stat(d); err == nil && st.IsDir() {
				return d, true, nil
			}
		}
		return "", true, fmt.Errorf("standard package %s not found", imp)
	}
	if d, err := os.Stat(filepath.Join(ctxt.GOROOT, "src", "vendor", imp)); err == nil && d.IsDir() {
		return filepath.Join(ctxt.GOROOT, "src", "vendor", imp), true, nil
	}
	best := ""
	for mp := range m.reqs {
		if (imp == mp || strings.HasPrefix(imp, mp+"/")) && len(mp) > len(best) {
			best = mp
		}
	}
	if best == "" {
		return "", false, fmt.Errorf("%s is not in go.mod", imp)
	}
	cache := os.Getenv("GOMODCACHE")
	if cache == "" {
		cache = filepath.Join(filepath.SplitList(ctxt.GOPATH)[0], "pkg", "mod")
	}
	return filepath.Join(cache, escapePath(best)+"@"+m.reqs[best], filepath.FromSlash(strings.TrimPrefix(imp[len(best):], "/"))), false, nil
}

// escapePath is the module cache's case encoding: "A" is written "!a".
func escapePath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// edge is one import in the binary's graph.
type edge struct{ from, to string }

// graph walks the imports reachable from the package at rel, for one target,
// and returns each package with its importer and whether it is standard.
func (m *module) graph(ctxt build.Context, rel string) (from map[string]edge, unsafeUsers []string, err error) {
	from = map[string]edge{}
	start := m.path + "/" + rel
	queue := []string{start}
	from[start] = edge{}
	for len(queue) > 0 {
		imp := queue[0]
		queue = queue[1:]
		if imp == "C" || imp == "unsafe" {
			continue
		}
		dir, isStd, err := m.resolve(ctxt, imp)
		if err != nil {
			return nil, nil, err
		}
		bp, err := ctxt.ImportDir(dir, 0)
		if err != nil {
			if _, ok := err.(*build.NoGoError); ok {
				continue
			}
			return nil, nil, fmt.Errorf("%s: %w", imp, err)
		}
		for _, next := range bp.Imports {
			if next == "unsafe" && !isStd {
				unsafeUsers = append(unsafeUsers, imp)
			}
			if _, seen := from[next]; !seen {
				from[next] = edge{from: imp, to: next}
				queue = append(queue, next)
			}
		}
	}
	return from, unsafeUsers, nil
}

// chain prints how the binary reaches imp.
func chain(from map[string]edge, imp string) string {
	var parts []string
	for p := imp; p != ""; p = from[p].from {
		parts = append(parts, p)
		if len(parts) > 64 {
			break
		}
	}
	slices.Reverse(parts)
	return strings.Join(parts, " -> ")
}

// check runs every rule on the module and returns the violations, sorted.
func check(root string) ([]string, error) {
	m, err := loadModule(root)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	add := func(format string, a ...any) {
		v := fmt.Sprintf(format, a...)
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, t := range targets {
		ctxt := targetContext(t.goos, t.goarch)
		pkgs, err := m.packages(ctxt)
		if err != nil {
			return nil, err
		}
		for _, p := range pkgs {
			checkPackage(m, p, add)
			if err := checkSource(p, add); err != nil {
				return nil, err
			}
		}
		if _, err := os.Stat(filepath.Join(root, "cmd", "muster")); err != nil {
			add("cmd/muster: missing: the graph test has no root")
			continue
		}
		from, unsafeUsers, err := m.graph(ctxt, "cmd/muster")
		if err != nil {
			return nil, err
		}
		for _, u := range unsafeUsers {
			if u == m.path+"/"+unsafeDir {
				continue
			}
			add("binary (%s): %s imports unsafe", t.goos, u)
		}
		for _, v := range kryptViolations(t.goos, from) {
			add("%s", v)
		}
		for imp := range from {
			if slices.Contains(banned, imp) {
				add("binary (%s): imports %s: %s", t.goos, imp, chain(from, imp))
			}
			if strings.HasPrefix(imp, m.path+"/") && layerOf(strings.TrimPrefix(imp, m.path+"/")) == testOnly {
				add("binary (%s): contains test-only %s", t.goos, imp)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func checkPackage(m *module, p pkg, add func(string, ...any)) {
	l := layerOf(p.rel)
	if p.rel == "." {
		add("%s: no package may live at the module root", m.path)
		return
	}
	if l == unknownLayer {
		add("%s: not in the layer table (internal/archtest/rules_test.go)", p.rel)
	}
	for _, imp := range p.imports {
		if slices.Contains(banned, imp) {
			add("%s: imports %s", p.rel, imp)
		}
		if fileAccess(imp) && l != cmdLayer && l != edgeLayer && l != toolLayer && l != testOnly {
			add("%s: imports %s; only cmd/muster, walk, bundle, tenant and store touch files", p.rel, imp)
		}
		if imp == "unsafe" && p.rel != unsafeDir {
			add("%s: imports unsafe", p.rel)
		}
		if !strings.HasPrefix(imp, m.path+"/") {
			continue
		}
		to := strings.TrimPrefix(imp, m.path+"/")
		tl := layerOf(to)
		switch {
		case tl == testOnly && l != testOnly:
			add("%s: imports test-only %s outside a test", p.rel, to)
		case tl == cmdLayer || tl == toolLayer:
			add("%s: imports %s", p.rel, to)
		case l == baseLayer && !slices.Contains(baseAllowed[p.rel], to):
			add("%s: base package imports %s", p.rel, to)
		case l == coreLayer && tl == edgeLayer:
			add("%s: core package imports edge package %s", p.rel, to)
		}
	}
	for _, imp := range p.testImps {
		if imp == "os/exec" && !slices.ContainsFunc(execTestDirs, func(d string) bool { return p.rel == d || strings.HasPrefix(p.rel, d+"/") }) {
			add("%s: a test imports os/exec; only internal/redact and scripts may", p.rel)
		}
	}
}

// checkSource runs the go/ast rules on the package's non-test files.
func checkSource(p pkg, add func(string, ...any)) error {
	fset := token.NewFileSet()
	l := layerOf(p.rel)
	renderer := p.rel == "internal/report" || strings.HasPrefix(p.rel, "internal/report/") ||
		p.rel == "internal/export" || strings.HasPrefix(p.rel, "internal/export/") ||
		p.rel == "internal/msp"
	collector := strings.HasPrefix(p.rel, "internal/collect/")
	for _, name := range p.goFiles {
		f, err := parser.ParseFile(fset, filepath.Join(p.dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		if file := path.Join(p.rel, name); p.rel == unsafeDir && file != unsafeFile && importName(f, "unsafe") != "" {
			add("%s: imports unsafe", file)
		}
		timeName := importName(f, "time")
		oneShotNames := map[string]string{}
		for pkgPath := range oneShot {
			if n := importName(f, pkgPath); n != "" {
				oneShotNames[n] = pkgPath
			}
		}
		watchFile := isWatchFile(p.rel, name)
		where := func(n ast.Node) string {
			pos := fset.Position(n.Pos())
			return path.Join(p.rel, name) + ":" + strconv.Itoa(pos.Line)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				sel, ok := x.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if renderer && sel.Sel.Name == "Raw" && len(x.Args) == 0 {
					add("%s: a renderer calls Raw; write evidence through safeout", where(x))
				}
			case *ast.SelectorExpr:
				// a selector, not a call: time.Now passed as a value counts too
				if id, ok := x.X.(*ast.Ident); ok && l != toolLayer && l != testOnly && oneShotNames[id.Name] != "" &&
					slices.Contains(oneShot[oneShotNames[id.Name]], x.Sel.Name) {
					add("%s: %s.%s; Muster is started by a scheduler and never waits or starts a process", where(x), oneShotNames[id.Name], x.Sel.Name)
				}
				if id, ok := x.X.(*ast.Ident); ok && timeName != "" && id.Name == timeName && wallClock(x.Sel.Name) &&
					p.rel != "internal/clock" && l != toolLayer {
					add("%s: time.%s; take the time from internal/clock", where(x), x.Sel.Name)
				}
			case *ast.GoStmt:
				if watchFile {
					add("%s: a goroutine in muster watch; a run does one thing and ends", where(x))
				}
			case *ast.ForStmt:
				if watchFile && x.Cond == nil && x.Init == nil && x.Post == nil {
					add("%s: a loop with no condition in muster watch; the scheduler repeats runs, not the program", where(x))
				}
			case *ast.BasicLit:
				if s, err := strconv.Unquote(x.Value); err == nil && x.Kind == token.STRING && namesProcessTable(s) {
					add("%s: names the process table; Muster reads no process list of its own", where(x))
				}
			case *ast.FuncDecl:
				if collector && x.Name.Name == "Collect" && x.Recv != nil && !returnsResultOnly(x.Type) {
					add("%s: Collect must return collect.Result and no error", where(x))
				}
			}
			return true
		})
	}
	return nil
}

// processTable lists what a program names to read the table of running
// processes: the proc file system, the BSD kernel's process tree and the
// Windows tools and classes that list processes.
var processTable = []string{"/proc", "kern.proc", "Win32_Process", "Get-Process", "tasklist", "CreateToolhelp32Snapshot", "EnumProcesses"}

// namesProcessTable says that a string literal is one of them: "/proc" alone or
// with a path below it, or one of the others as a word of the text.
func namesProcessTable(s string) bool {
	for _, w := range processTable {
		if w == "/proc" {
			if s == w || strings.HasPrefix(s, w+"/") {
				return true
			}
			continue
		}
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

func wallClock(name string) bool { return name == "Now" || name == "Since" || name == "Until" }

// importName is the name a file uses for an import path, or "".
func importName(f *ast.File, ipath string) string {
	for _, s := range f.Imports {
		if p, _ := strconv.Unquote(s.Path.Value); p == ipath {
			if s.Name != nil {
				return s.Name.Name
			}
			return path.Base(ipath)
		}
	}
	return ""
}

func returnsResultOnly(ft *ast.FuncType) bool {
	if ft.Results == nil || len(ft.Results.List) != 1 || len(ft.Results.List[0].Names) > 1 {
		return false
	}
	switch t := ft.Results.List[0].Type.(type) {
	case *ast.SelectorExpr:
		id, ok := t.X.(*ast.Ident)
		return ok && id.Name == "collect" && t.Sel.Name == "Result"
	case *ast.Ident:
		return t.Name == "Result"
	}
	return false
}
