// Package repo reads one repository: its workflows, composite actions,
// dependency manifests, lock files, Dockerfiles, source imports and repo-local
// agent configs. It works on file contents it is handed. It never opens a
// file, never reads .git, never runs git and never evaluates a workflow
// expression: "${{ ... }}" is text.
package repo

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// Collector names this scanner on the source records it writes.
const (
	Collector = "repo"
	Version   = "0.1.0"
)

// File is one allowlisted file of the checkout.
type File struct {
	Path string // repository-relative, slash-separated
	Data []byte
}

// Link is a symbolic link of the checkout; its target is never opened.
type Link struct {
	Path, Target string
}

// Input is one repository to scan.
type Input struct {
	Tenant  string
	Host    model.ID // the machine the checkout was read on; may be empty
	Repo    string   // the repository's name: the scope root of its agents
	Files   []File
	Links   []Link
	Catalog *catalog.Catalog
	Clock   clock.Clock
	// Config reads a repo-local agent config with the collectors' readers.
	// When it is nil the file is recorded as a source only.
	Config func(path string, data []byte) ([]model.Record, []model.Note)
}

// Result is what a scan found.
type Result struct {
	Records []model.Record
	Notes   []model.Note
}

// Class is what the scanner does with a file.
type Class uint8

const (
	Skip Class = iota
	Workflow
	Action
	Manifest
	Lock
	Dockerfile
	Config
	Code
	Instructions // text that steers an agent, scanned for hidden text
)

// Read limits per class, in bytes. A code file is cut at its limit; any other
// file over its limit is not read.
const (
	CodeBytes     = 256 << 10
	LockBytes     = 32 << 20
	DockerBytes   = 1 << 20
	MaxCodeFiles  = 5000
	maxEvidence   = 32
	maxCallDepth  = 8
	maxActionNest = 8
)

// Limit is how many bytes of a file of class c the scanner reads.
func (c Class) Limit() int {
	switch c {
	case Workflow, Action:
		return parse.DefaultWorkflowBytes
	case Manifest, Config:
		return parse.DefaultConfigBytes
	case Lock:
		return LockBytes
	case Dockerfile:
		return DockerBytes
	case Code, Instructions:
		return CodeBytes
	}
	return 0
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, "site-packages": true}

var lockNames = map[string]bool{"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true,
	"pnpm-lock.yaml": true, "poetry.lock": true, "uv.lock": true, "Pipfile.lock": true, "go.sum": true}

var configDirs = map[string]bool{".claude": true, ".cursor": true, ".gemini": true, ".codex": true}

var configFiles = map[string]bool{".mcp.json": true}

// The names are matched in lower case: some file systems ignore case.
var steeringNames = map[string]bool{"claude.md": true, "claude.local.md": true, "agents.md": true,
	"agents.override.md": true, "gemini.md": true, "skill.md": true, ".cursorrules": true}

var steeringDirs = map[string]bool{".claude": true, ".cursor": true, ".gemini": true, ".codex": true, ".agents": true}

// steering reports whether a file's text is read by an agent as instructions.
func steering(p string) bool {
	low := strings.ToLower(p)
	segs := strings.Split(low, "/")
	dirs, base := segs[:len(segs)-1], segs[len(segs)-1]
	ext := path.Ext(base)
	if steeringNames[base] || low == ".github/copilot-instructions.md" ||
		strings.HasPrefix(low, ".github/instructions/") && strings.HasSuffix(base, ".instructions.md") ||
		strings.HasPrefix(low, ".github/agents/") && ext == ".md" {
		return true
	}
	for i, s := range dirs {
		if s == ".cursor" && i+1 < len(dirs) && dirs[i+1] == "rules" {
			return true
		}
		if steeringDirs[s] && (ext == ".md" || ext == ".mdc") {
			return true
		}
	}
	return false
}

// Steers reports whether p is an instruction file, or a folder that may hold
// some.
func Steers(p string) bool {
	return Classify(p) == Instructions || Classify(p+"/x.instructions.md") == Instructions || strings.EqualFold(p, ".github")
}

var codeExts = map[string]bool{".py": true, ".ts": true, ".tsx": true, ".mts": true, ".cts": true, ".js": true,
	".jsx": true, ".mjs": true, ".cjs": true, ".go": true}

// Skipped reports whether a directory of this name is never read.
func Skipped(name string) bool { return skipDirs[name] }

// Classify says whether the repository file at p is read, and how. Anything
// under .git is never read.
func Classify(p string) Class {
	p, ok := clean(p)
	if !ok {
		return Skip
	}
	segs := strings.Split(p, "/")
	dir, base := path.Dir(p), path.Base(p)
	for _, s := range segs[:len(segs)-1] {
		if skipDirs[s] {
			return Skip
		}
	}
	if base == ".git" {
		return Skip
	}
	ext := strings.ToLower(path.Ext(base))
	switch {
	case steering(p):
		return Instructions
	case dir == ".github/workflows" && (ext == ".yml" || ext == ".yaml"):
		return Workflow
	case base == "action.yml" || base == "action.yaml":
		return Action
	case lockNames[base]:
		return Lock
	case base == "package.json" || base == "pyproject.toml" || base == "go.mod" || base == "Pipfile" ||
		strings.HasPrefix(base, "requirements") && ext == ".txt" || path.Base(dir) == "requirements" && ext == ".txt":
		return Manifest
	case strings.HasPrefix(base, "Dockerfile") || ext == ".dockerfile" || ext == ".containerfile" || base == "Containerfile":
		return Dockerfile
	case configFiles[base] || p == ".vscode/mcp.json" || p == ".github/copilot-instructions.md" ||
		slices.ContainsFunc(segs[:len(segs)-1], func(s string) bool { return configDirs[s] }):
		return Config
	case codeExts[ext]:
		return Code
	}
	return Skip
}

// clean makes p a repository-relative slash path, refusing absolute paths and
// paths that leave the repository.
func clean(p string) (string, bool) {
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return "", false
	}
	p = path.Clean(p)
	if p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return "", false
	}
	return p, true
}

// scanner holds one scan's state.
type scanner struct {
	in      Input
	cat     *catalog.Catalog
	files   map[string]*File
	sources map[string]model.ID
	actions map[string]*composite
	recs    []model.Record
	notes   []model.Note
}

// Scan reads the files of one repository into records and notes.
func Scan(in Input) Result {
	if !model.ValidSlug(in.Tenant) {
		return Result{Notes: []model.Note{{Rule: "MS-900", Reason: "internal", Message: model.T("the tenant name is not valid")}}}
	}
	s := &scanner{in: in, cat: in.Catalog, files: map[string]*File{}, sources: map[string]model.ID{}, actions: map[string]*composite{}}
	if s.cat == nil {
		c, err := catalog.Builtin()
		if err != nil {
			return Result{Notes: []model.Note{{Rule: "MS-900", Reason: "internal", Message: model.T("the built-in catalogue did not load")}}}
		}
		s.cat = c
	}
	if s.in.Clock == nil {
		s.in.Clock = clock.System{}
	}
	byClass := map[Class][]*File{}
	for i := range in.Files {
		f := &in.Files[i]
		p, ok := clean(f.Path)
		if !ok {
			continue
		}
		if _, dup := s.files[p]; dup {
			continue
		}
		c := Classify(p)
		if c == Skip {
			continue
		}
		g := &File{Path: p, Data: f.Data}
		s.files[p] = g
		byClass[c] = append(byClass[c], g)
	}
	for _, fs := range byClass {
		slices.SortFunc(fs, func(a, b *File) int { return strings.Compare(a.Path, b.Path) })
	}
	s.workflows(byClass[Workflow])
	deps := s.dependencies(byClass[Manifest], byClass[Lock], byClass[Dockerfile])
	imps := s.imports(byClass[Code])
	s.frameworks(deps, imps)
	s.configs(byClass[Config])
	s.instructions(byClass[Instructions])
	s.linked(in.Links)
	return Result{Records: s.recs, Notes: s.notes}
}

// source returns the ID of the source record for f, writing the record the
// first time.
func (s *scanner) source(f *File, format string, st model.ParseState) model.ID {
	if id, ok := s.sources[f.Path]; ok {
		return id
	}
	sum := sha256.Sum256(f.Data)
	h := hex.EncodeToString(sum[:])
	id := model.SourceID(s.in.Tenant, h)
	s.sources[f.Path] = id
	s.recs = append(s.recs, &model.Source{
		Common: model.Common{ID: id, Kind: model.KindSource, Tenant: s.in.Tenant, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: id, Path: model.T(f.Path)}}},
		Path: model.T(f.Path), SHA256: h, Size: int64(len(f.Data)), Collector: Collector, CollectorVersion: Version,
		Format: format, Parse: st,
	})
	return id
}

// parsed reads f in format ft, writing its source record and any refusal.
func (s *scanner) parsed(f *File, ft parse.Format, lim parse.Limits) (*parse.Tree, model.ID) {
	res := parse.Parse(ft, f.Data, lim)
	st := model.ParseOK
	switch {
	case res.Refusal != nil && res.Refusal.Rule == "MS-902":
		st = model.ParseTooLarge
	case res.Refusal != nil:
		st = model.ParseRefused
	case len(res.Tree.Notes) > 0:
		st = model.ParseNotes
	}
	id := s.source(f, string(ft), st)
	if res.Refusal != nil {
		n := *res.Refusal
		n.Source, n.Path = id, model.T(f.Path)
		s.notes = append(s.notes, n)
		return nil, id
	}
	return res.Tree, id
}

func (s *scanner) tooLarge(f *File, format string) {
	id := s.source(f, format, model.ParseTooLarge)
	s.notes = append(s.notes, model.Note{Rule: "MS-902", Reason: "too-large", Source: id, Path: model.T(f.Path),
		Message: model.T("the file is over the read limit and was not read")})
}

// configs hands repo-local agent configs to the collectors' readers, or
// records them as sources.
func (s *scanner) configs(fs []*File) {
	for _, f := range fs {
		if len(f.Data) > Config.Limit() {
			s.tooLarge(f, "config")
			continue
		}
		if s.in.Config == nil {
			s.source(f, "config", model.ParseNotParsed)
			continue
		}
		recs, notes := s.in.Config(f.Path, f.Data)
		s.recs = append(s.recs, recs...)
		s.notes = append(s.notes, notes...)
	}
}

// instructions looks for hidden text the way the collected instruction files
// are looked at.
func (s *scanner) instructions(fs []*File) {
	for _, f := range fs {
		id := s.source(f, "instructions", model.ParseOK)
		sum := sha256.Sum256(f.Data)
		in := collect.Input{Tenant: s.in.Tenant, File: collect.File{Path: model.T(f.Path), SHA256: hex.EncodeToString(sum[:])}}
		for _, n := range instructions.Scan(in, f.Data) {
			n.Source = id
			s.notes = append(s.notes, n)
		}
	}
}

// linked says which links may stand for instructions that were not read: a
// link to a file that is read here is covered by it.
func (s *scanner) linked(links []Link) {
	isLink := map[string]bool{}
	for _, l := range links {
		if p, ok := clean(l.Path); ok {
			isLink[p] = true
		}
	}
	for _, l := range links {
		p, ok := clean(l.Path)
		if !ok || !Steers(p) {
			continue
		}
		if t, ok := follow(p, l.Target, isLink); ok && s.files[t] != nil && Classify(t) == Instructions {
			continue
		}
		s.unreadNote("link", p, "a link to instructions is not followed", l.Target)
	}
}

// follow says where the link at p leads, when the file system cannot read the
// target differently from its text: ".." only at the start, and no folder on
// the way that is itself a link.
func follow(p, target string, isLink map[string]bool) (string, bool) {
	at := strings.Split(p, "/")
	at = at[:len(at)-1]
	named := false
	// An absolute target or an empty segment leaves "//" or a leading "/", which names no file read.
	for _, seg := range strings.Split(target, "/") {
		switch {
		case named && (seg == "." || seg == ".."):
			return "", false
		case seg == ".":
		case seg == "..":
			if len(at) == 0 {
				return "", false
			}
			at = at[:len(at)-1]
		default:
			named = true
			at = append(at, seg)
		}
	}
	for i := 1; i < len(at); i++ {
		if isLink[strings.Join(at[:i], "/")] {
			return "", false
		}
	}
	return strings.Join(at, "/"), true
}

// unreadNote records an MS-902 about this repository alone: its source is not
// shared with another repository or another target.
func (s *scanner) unreadNote(reason, p, message string, locator ...string) {
	id := model.NewID(s.in.Tenant, model.KindSource, append([]string{reason, s.in.Repo, p}, locator...)...)
	s.recs = append(s.recs, &model.Source{
		Common: model.Common{ID: id, Kind: model.KindSource, Tenant: s.in.Tenant, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: id, Path: model.T(p)}}},
		Path: model.T(p), Collector: Collector, CollectorVersion: Version, Parse: model.ParseNotParsed,
	})
	s.notes = append(s.notes, model.Note{Rule: "MS-902", Reason: reason, Source: id, Path: model.T(p), Message: model.T(message)})
}

func (s *scanner) ev(src model.ID, p string, line int, ptr string) model.Evidence {
	return model.Evidence{Source: src, Path: model.T(p), Line: line, Pointer: model.T(ptr)}
}

// addEvidence appends e unless it is already there or the list is full.
func addEvidence(es []model.Evidence, e model.Evidence) []model.Evidence {
	if len(es) >= maxEvidence {
		return es
	}
	for _, x := range es {
		if x.Source == e.Source && x.Line == e.Line && x.Pointer.Equal(e.Pointer) {
			return es
		}
	}
	return append(es, e)
}
