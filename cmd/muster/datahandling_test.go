package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const dataHandlingPage = "../../docs/data-handling.md"

var (
	codeSpan   = regexp.MustCompile("`([^`\n]+)`")
	pathSpan   = regexp.MustCompile(`^((?:cmd|internal|scripts|docs|testdata|examples)/[A-Za-z0-9_./-]+)(?:#([A-Za-z_][A-Za-z0-9_]*))?$`)
	testSpan   = regexp.MustCompile(`^(?:Test|Fuzz)[A-Za-z0-9_]+$`)
	mdLink     = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	headingRow = regexp.MustCompile(`(?m)^#{1,6} +(.+?) *$`)
)

// outsideFences returns the page without its fenced code blocks.
func outsideFences(page string) string {
	var b strings.Builder
	fenced := false
	for _, line := range strings.Split(page, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		if !fenced {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

// slug is the anchor GitHub gives a heading.
func slug(heading string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(heading) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

func anchorsOf(markdown string) map[string]bool {
	out := map[string]bool{}
	for _, m := range headingRow.FindAllStringSubmatch(outsideFences(markdown), -1) {
		out[slug(m[1])] = true
	}
	return out
}

// moduleIndex is what the page may refer to: the Go declarations of each file
// and the test functions of the module.
type moduleIndex struct {
	root  string
	decls map[string]map[string]bool
	tests map[string]bool
}

func newModuleIndex(t testing.TB, root string) *moduleIndex {
	t.Helper()
	ix := &moduleIndex{root: root, decls: map[string]map[string]bool{}, tests: map[string]bool{}}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || d.Name() == ".git") {
			return fs.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		names := map[string]bool{}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				names[d.Name.Name] = true
				if strings.HasSuffix(p, "_test.go") && d.Recv == nil && (strings.HasPrefix(d.Name.Name, "Test") || strings.HasPrefix(d.Name.Name, "Fuzz")) {
					ix.tests[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						names[s.Name.Name] = true
					case *ast.ValueSpec:
						for _, n := range s.Names {
							names[n.Name] = true
						}
					}
				}
			}
		}
		ix.decls[filepath.ToSlash(rel)] = names
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

// referenceProblems checks every file, name, test and link that a page names.
// dir is the folder of the page, relative to the module root.
func (ix *moduleIndex) referenceProblems(dir, page string) []string {
	var out []string
	text := outsideFences(page)
	own := anchorsOf(page)
	for _, m := range codeSpan.FindAllStringSubmatch(text, -1) {
		span := m[1]
		if testSpan.MatchString(span) {
			if !ix.tests[span] {
				out = append(out, "no test named "+span)
			}
			continue
		}
		p := pathSpan.FindStringSubmatch(span)
		if p == nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(ix.root, filepath.FromSlash(p[1]))); err != nil {
			out = append(out, "no file "+p[1])
			continue
		}
		if p[2] == "" {
			continue
		}
		names, ok := ix.decls[p[1]]
		switch {
		case !ok:
			out = append(out, p[1]+" is not a Go file, so it has no name "+p[2])
		case !names[p[2]]:
			out = append(out, p[1]+" declares no "+p[2])
		}
	}
	for _, m := range mdLink.FindAllStringSubmatch(text, -1) {
		target, anchor, _ := strings.Cut(m[1], "#")
		if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
			continue
		}
		if target == "" {
			if !own[anchor] {
				out = append(out, "no heading #"+anchor+" on this page")
			}
			continue
		}
		file := filepath.Join(ix.root, filepath.FromSlash(dir), filepath.FromSlash(target))
		data, err := os.ReadFile(file)
		if err != nil {
			out = append(out, "no file for the link "+m[1])
			continue
		}
		if anchor != "" && (!strings.HasSuffix(target, ".md") || !anchorsOf(string(data))[anchor]) {
			out = append(out, "no heading #"+anchor+" in "+target)
		}
	}
	return out
}

var (
	writeCalls  = []string{"MkdirAll", "Mkdir", "MkdirTemp", "CreateTemp", "WriteFile", "Rename", "Link", "Symlink", "Chmod", "Chtimes"}
	removeCalls = []string{"Remove", "RemoveAll"}
)

// fileCalls lists, per Go file of cmd and internal, the calls that create,
// change or remove a file.
func fileCalls(root string) (writers, removers []string) {
	for _, top := range []string{"cmd", "internal"} {
		filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.HasPrefix(rel, "internal/testkit/") {
				return nil
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), p, src, parser.SkipObjectResolution)
			if err != nil {
				return nil
			}
			var writes, removes bool
			ast.Inspect(f, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := c.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				name := sel.Sel.Name
				recv, _ := sel.X.(*ast.Ident)
				switch {
				case slices.Contains(writeCalls, name):
					writes = true
				case slices.Contains(removeCalls, name):
					removes = true
				case name == "Create" && recv != nil && recv.Name == "os":
					writes = true
				case name == "OpenFile":
					call := string(src[c.Pos()-1 : c.End()-1])
					writes = writes || strings.Contains(call, "O_WRONLY") || strings.Contains(call, "O_RDWR") || strings.Contains(call, "O_CREATE")
				}
				return true
			})
			if writes {
				writers = append(writers, rel)
			}
			if removes {
				removers = append(removers, rel)
			}
			return nil
		})
	}
	return writers, removers
}

// section returns the text of a second-level section of the page.
func section(page, heading string) string {
	_, rest, ok := strings.Cut(page, "\n## "+heading+"\n")
	if !ok {
		return ""
	}
	body, _, _ := strings.Cut(rest, "\n## ")
	return body
}

// siteProblems requires the page to name every file that writes or removes a
// file, so a new place that does so cannot go unreviewed.
func siteProblems(root, page string) []string {
	var out []string
	writers, removers := fileCalls(root)
	stored, kept := section(page, "Where data is stored"), section(page, "How long data is kept")
	for _, f := range writers {
		if !strings.Contains(stored, "`"+f+"#") && !strings.Contains(stored, "`"+f+"`") {
			out = append(out, f+" creates files and is not named in \"Where data is stored\"")
		}
	}
	for _, f := range removers {
		if !strings.Contains(kept, "`"+f+"#") && !strings.Contains(kept, "`"+f+"`") {
			out = append(out, f+" removes files and is not named in \"How long data is kept\"")
		}
	}
	if len(writers) == 0 || len(removers) == 0 {
		out = append(out, "found no file writers or removers: the scan is broken")
	}
	return out
}

var (
	wordingBans = regexp.MustCompile(`\b20[0-9]{2}-[0-9]{2}-[0-9]{2}\b|\bM[0-9]+\b|(?i)\bphase\b|\bmilestone\b|\bstep [0-9]`)
	pageHeads   = []string{"Short answers", "What Muster reads", "What Muster never reads or keeps", "What leaves the machine",
		"What a bundle holds and how it is protected", "Where data is stored", "How long data is kept", "How to delete data",
		"What the report files hold", "MSP view and the client report", "Personal data", "Sub-processors", "Known limits"}
)

func wordingProblems(page string) []string {
	var out []string
	if m := wordingBans.FindString(outsideFences(page)); m != "" {
		out = append(out, "the page holds a date or build shorthand: "+m)
	}
	for _, h := range pageHeads {
		if section(page, h) == "" {
			out = append(out, "no section "+h)
		}
	}
	return out
}

func TestDataHandlingReferencesExist(t *testing.T) {
	page := string(read(t, dataHandlingPage))
	root := "../.."
	ix := newModuleIndex(t, root)
	problems := ix.referenceProblems("docs", page)
	problems = append(problems, siteProblems(root, page)...)
	problems = append(problems, wordingProblems(page)...)
	for _, p := range problems {
		t.Error(p)
	}
	if n := len(codeSpan.FindAllString(page, -1)); n < 100 {
		t.Errorf("only %d code spans: the page lost its references", n)
	}
}

// The check must fail for each kind of wrong reference, or it proves nothing.
func TestDataHandlingCheckCatchesWrongReferences(t *testing.T) {
	ix := newModuleIndex(t, "../..")
	good := "See `internal/tenant/tenant.go#StoreBundle`, `TestNoNet`, [saas](architecture/saas.md#what-is-stored) and `cmd/muster/main.go`.\n"
	if p := ix.referenceProblems("docs", good); len(p) != 0 {
		t.Fatalf("a correct page has problems: %v", p)
	}
	for name, bad := range map[string]string{
		"a file that does not exist":       "`internal/tenant/nothing.go`",
		"a name the file does not have":    "`internal/tenant/tenant.go#NoSuchName`",
		"a name in a file that is not Go":  "`docs/support.md#StoreBundle`",
		"a test that does not exist":       "`TestNoSuchThingAtAll`",
		"a fuzz target that does not":      "`FuzzNoSuchThingAtAll`",
		"a link to a missing page":         "[x](architecture/nothing.md)",
		"a link to a missing heading":      "[x](architecture/saas.md#no-such-heading)",
		"a link to a missing heading here": "[x](#no-such-heading)",
	} {
		if p := ix.referenceProblems("docs", good+bad+"\n"); len(p) != 1 {
			t.Errorf("%s: problems %v", name, p)
		}
	}
	fenced := good + "```\n`internal/tenant/nothing.go` `TestNoSuchThingAtAll`\n```\n"
	if p := ix.referenceProblems("docs", fenced); len(p) != 0 {
		t.Errorf("a fenced block is checked: %v", p)
	}
}

func TestDataHandlingCheckCatchesAnUnlistedWriter(t *testing.T) {
	page := string(read(t, dataHandlingPage))
	if p := siteProblems("../..", page); len(p) != 0 {
		t.Fatalf("the page has problems: %v", p)
	}
	kept := strings.Index(page, "\n## How long data is kept\n")
	for name, doctored := range map[string]string{
		"a writer that is not named":  strings.ReplaceAll(page, "cmd/muster/acceptcmd.go", "cmd/muster/elsewhere.go"),
		"a remover that is not named": page[:kept] + strings.ReplaceAll(page[kept:], "internal/store/store.go", "internal/store/elsewhere.go"),
	} {
		if p := siteProblems("../..", doctored); len(p) != 1 {
			t.Errorf("%s: problems %v", name, p)
		}
	}
}

func TestDataHandlingWordingCheck(t *testing.T) {
	page := string(read(t, dataHandlingPage))
	if p := wordingProblems(page); len(p) != 0 {
		t.Fatalf("the page has problems: %v", p)
	}
	for name, bad := range map[string]string{"a date": "Made on 2027-01-08.", "build shorthand": "Done in M3.", "a phase": "In the first phase."} {
		if len(wordingProblems(page+"\n"+bad+"\n")) == 0 {
			t.Errorf("%s is not caught", name)
		}
	}
	if len(wordingProblems(strings.Replace(page, "\n## Known limits\n", "\n## Other\n", 1))) == 0 {
		t.Error("a missing section is not caught")
	}
}
