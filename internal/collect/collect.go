// Package collect holds the contract between the files of a bundle and the
// collectors that turn them into census records. Collectors are pure: bytes
// in, records and notes out. They never fail on bad input, never run or open
// anything, and never see a secret value: secrets in a bundle are already
// placeholders.
package collect

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// File describes one file of a bundle. It mirrors the bundle manifest entry
// (collect cannot import the bundle package, which touches files).
type File struct {
	Path      model.Text // as collected, with the user's home as the tool wrote it
	Kind      string     // allowlist kind, "tool/file", e.g. "claude-code/settings"
	Scope     string     // managed, user, project, local, system or repo
	User      model.Text // OS user whose home the file is in; empty for system files
	Project   model.Text // project root for project and local files
	SHA256    string     // of the redacted content
	Size      int64
	Mode      string // octal, e.g. "0600"
	UID       *int
	MTime     string
	Truncated bool // only the first part was kept (instruction files)

	// Metadata is true for a credential file: no content, only JSONKeys.
	Metadata     bool
	JSONKeys     []model.Text
	SharedFolder bool

	// Siblings are the names of the other entries in the file's directory,
	// when the walker listed them (skill directories); nil when unknown.
	Siblings []model.Text
	// SiblingsCut says the names of the folder's files are not all of them.
	SiblingsCut bool
}

// Input is one file for one collector.
type Input struct {
	Tenant  string
	Host    model.ID
	File    File
	Tree    *parse.Tree // nil when the file did not parse or is not structured
	Text    []byte      // redacted bytes; a collector parses them when Tree is nil
	Catalog *catalog.Catalog

	// Related are the other files of the same tool in the bundle, for files
	// that refer to each other (a state file names which project servers are
	// enabled; managed settings filter every server). A collector reads them
	// but makes records only for File. Nil when the caller does not group
	// files; the collector then reports less as known, never less as present.
	Related []Input

	Trees *Trees // shared by the inputs of one bundle; nil parses every time
}

// Result is what a collector returns. Notes become MS-062 and MS-900 to
// MS-903 findings; a note with no rule is evidence quality (unknown keys).
type Result struct {
	Records []model.Record
	Notes   []model.Note
	// Unproven are agents in Records that this file alone does not show: a
	// project's file says nothing about what is installed.
	Unproven []model.ID
	// ProvenBy names, for an unproven agent, another that shows it: an outside
	// agent of a project file is kept when the editor that starts it is shown.
	ProvenBy map[model.ID]model.ID
}

// Collector turns the files it claims into records.
type Collector interface {
	Name() string            // "claude-code"
	Version() string         // bumps when parsing rules change
	Claims(f File) bool      // by the kind set at collection
	Collect(in Input) Result // never fails: bad input becomes notes
}

// Note reasons a collector adds besides the parser's.
const (
	ReasonUnknownKeys  = "unknown-keys"      // keys the collector does not know; names in Keys
	ReasonLimits       = "limits"            // something the tool decides that no file shows
	ReasonVariants     = "variants"          // an entry had more readings than the collector keeps
	ReasonServers      = "servers"           // a file listed more servers than the collector keeps
	ReasonUsers        = "users"             // a system file was attributed to more users than the collector keeps
	ReasonUnknownValue = "unknown-value"     // a setting holds a value the collector does not know
	ReasonShape        = "unexpected-shape"  // a key the collector reads holds the wrong kind of value
	ReasonInternal     = "internal"          // a collector failed on this file; see Run
	ReasonProjectsCut  = "projects-left-out" // listed projects that grant nothing were not read
	ReasonElsewhere    = "about-elsewhere"   // a remark on something outside the file, which was read
)

// ShapeNote makes the MS-901 note for a key whose value is not the kind the
// collector reads (a string where a list belongs). The value is not read, so
// what it would have meant is unknown: the note says so instead of dropping
// it. want names the kind ("list", "map"); ptr and line say where.
func ShapeNote(in Input, ptr string, line int, want string) model.Note {
	return ShapeNoteAt(SourceID(in), in.File.Path, ptr, line, want)
}

// ShapeNoteAt is ShapeNote for a caller that holds the file's source ID and
// path instead of its Input.
func ShapeNoteAt(src model.ID, path model.Text, ptr string, line int, want string) model.Note {
	return model.Note{Rule: "MS-901", Reason: ReasonShape, Source: src, Path: path, Line: line,
		Pointer: model.T(ptr), Message: model.T("expected a " + want)}
}

// Run calls a collector and turns a panic into an MS-900 note and a refused
// Source, so a bug in one parser lists its file instead of hiding every other
// file of the bundle. The note carries no content from the file.
func Run(c Collector, in Input) (res Result) {
	defer func() {
		if recover() != nil {
			res = Result{
				Records: []model.Record{Source(in, c.Name(), c.Version(), "", nil, true)},
				Notes: []model.Note{{Rule: "MS-900", Reason: ReasonInternal, Source: SourceID(in),
					Path: in.File.Path}},
			}
		}
	}()
	return c.Collect(in)
}

// TreeOf returns the input's tree, parsing Text in format f when the caller
// gave none. The refusal, if any, is returned as a note for the file.
func TreeOf(in Input, f parse.Format, lim parse.Limits) (*parse.Tree, *model.Note) {
	if in.Tree != nil {
		return in.Tree, nil
	}
	if in.File.Metadata || in.Text == nil {
		return nil, nil
	}
	res := in.Trees.parse(in, f, lim)
	if res.Refusal != nil {
		n := *res.Refusal
		n.Source = SourceID(in)
		n.Path = in.File.Path
		return nil, &n
	}
	return res.Tree, nil
}

// SourceID is the ID of the file's Source record.
func SourceID(in Input) model.ID { return model.SourceID(in.Tenant, in.File.SHA256) }

// TreeNotes turns the parser's notes on a tree into model notes for the
// file. Only the notes a reader should see as a finding are kept: the rest
// stay on the Source as its parse state.
func TreeNotes(in Input, t *parse.Tree) []model.Note {
	if t == nil {
		return nil
	}
	var out []model.Note
	for _, n := range t.Notes {
		switch n.Reason {
		case parse.NoteCut, parse.NoteMoreNotes:
			out = append(out, model.Note{Rule: "MS-900", Reason: n.Reason, Source: SourceID(in),
				Path: in.File.Path, Line: n.Line, Pointer: model.T(n.Pointer)})
		}
	}
	return out
}

// Source makes the Source record of the input's file.
func Source(in Input, collector, version string, f parse.Format, t *parse.Tree, refused bool) *model.Source {
	s := &model.Source{Path: in.File.Path, SHA256: in.File.SHA256, Size: in.File.Size,
		Collector: collector, CollectorVersion: version, Format: string(f)}
	s.Common = model.Common{ID: SourceID(in), Kind: model.KindSource, Tenant: in.Tenant,
		Confidence: model.Declared, Evidence: []model.Evidence{{Source: SourceID(in), Path: in.File.Path}}}
	switch {
	case in.File.Metadata:
		s.Parse = model.ParseNotParsed
	case refused:
		s.Parse = model.ParseRefused
	case t != nil && len(t.Notes) > 0:
		s.Parse = model.ParseNotes
	default:
		s.Parse = model.ParseOK
	}
	return s
}

// ProjectKey writes a project path the way context IDs use it, so that a
// project named in a state file and a file collected under it meet: the
// canonical path, with the user's home written as "~user". The home is
// recognised by the usual places only; the path itself is never opened.
func ProjectKey(p, user string) string {
	p = model.CanonicalPath(strings.TrimSpace(p), "", "")
	if user == "" {
		return p
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		return "~" + user + p[1:]
	}
	for _, home := range []string{"/Users/" + user, "/home/" + user, "c:/Users/" + user, "c:/users/" + user} {
		if p == home || strings.HasPrefix(p, home+"/") {
			return "~" + user + p[len(home):]
		}
	}
	return p
}

// ToolDirs are the per-tool directories a project keeps its settings in: a file
// under one of them belongs to the directory that holds it.
var ToolDirs = []string{".claude", ".cursor", ".vscode", ".codex", ".gemini", ".github", ".devin", ".windsurf", ".cline", ".clinerules", ".roo", ".continue", ".agents", ".zed", ".aiassistant", ".junie"}

// ProjectRoot is the project a project or local file belongs to: the root
// the bundle gave, else worked out from the path the same way for every kind
// of file. Files under a tool directory (".claude", ".cursor", ".vscode",
// ".codex", ".gemini", ".github", ".devin", ".windsurf", ".cline", ".clinerules",
// ".roo", ".continue", ".agents", ".zed", ".aiassistant", ".junie": settings, skills, rules, subagents) belong to the directory that holds it; any other file (.mcp.json, CLAUDE.md, AGENTS.md)
// belongs to its own directory.
func ProjectRoot(f File) string {
	if p := f.Project.Raw(); p != "" {
		return p
	}
	segs := strings.Split(strings.ReplaceAll(f.Path.Raw(), `\`, "/"), "/")
	for i := len(segs) - 2; i >= 0; i-- { // the last segment is the file name
		if slices.Contains(ToolDirs, segs[i]) {
			return strings.Join(segs[:i], "/")
		}
	}
	if len(segs) < 2 {
		return ""
	}
	return strings.Join(segs[:len(segs)-1], "/")
}

// FileProject is ProjectRoot written the way context IDs use it.
func FileProject(f File, user string) string { return ProjectKey(ProjectRoot(f), user) }

// MaxProjects is the most projects of one user read from a file that lists
// them, and MaxGranting the most when their entries grant something.
const (
	MaxProjects = 200
	MaxGranting = 2000
)

// Listed is one project a user's file lists. Telling says its entry gives the
// agent something: a server, an approval, trust.
type Listed struct {
	Key     string
	Telling bool
}

// CapProjects picks a user's listed projects: all those the bundle holds files
// of, the telling ones up to MaxGranting, then the rest in the order listed
// while fewer than MaxProjects are picked. cut counts the distinct projects not
// picked, and over the telling ones among them.
func CapProjects(in Input, user string, list []Listed) (read map[string]bool, cut, over int) {
	held := map[string]bool{}
	for _, f := range in.Related {
		if s := f.File.Scope; (s == string(model.ScopeProject) || s == string(model.ScopeLocal)) && !f.File.Metadata {
			held[FileProject(f.File, user)] = true
		}
	}
	telling := map[string]bool{} // by every distinct key listed
	for _, l := range list {
		telling[l.Key] = telling[l.Key] || l.Telling
	}
	read = map[string]bool{}
	for rank := range 3 {
		for _, l := range list {
			switch {
			case read[l.Key], rank == 0 && !held[l.Key], rank == 1 && !telling[l.Key]:
			case rank == 0, rank == 1 && len(read) < MaxGranting, len(read) < MaxProjects:
				read[l.Key] = true
			}
		}
	}
	for key, t := range telling {
		if t && !read[key] {
			over++
		}
	}
	return read, len(telling) - len(read), over
}

// ProjectsLeftOut is the note for projects a file lists and CapProjects did not
// pick. When some of them grant something, nothing found in one can be closed.
func ProjectsLeftOut(in Input, cut, over int) model.Note {
	n := model.Note{Rule: "MS-902", Reason: ReasonProjectsCut, Source: SourceID(in), Path: in.File.Path, Pointer: model.T("/projects"),
		Message: model.T(fmt.Sprintf("%d listed projects were not read: at most %d per user are, and any more that grant something", cut, MaxProjects))}
	if over > 0 {
		n.Reason = ReasonLimits
		n.Message = model.T(fmt.Sprintf("%d listed projects were not read, %d of them with a grant: at most %d that grant something are", cut, over, MaxGranting))
	}
	return n
}

// Trees keeps what parsing made of each file, so that files which read each
// other do not parse one another again and again.
type Trees struct{ m map[treeKey]parse.Result }

type treeKey struct {
	sha    string
	format parse.Format
	max    int64
}

// NewTrees makes an empty cache; it is not safe for concurrent use.
func NewTrees() *Trees { return &Trees{m: map[treeKey]parse.Result{}} }

func (t *Trees) parse(in Input, f parse.Format, lim parse.Limits) parse.Result {
	if t == nil || in.File.SHA256 == "" {
		return parse.Parse(f, in.Text, lim)
	}
	k := treeKey{in.File.SHA256, f, int64(lim.MaxBytes)}
	res, ok := t.m[k]
	if !ok {
		res = parse.Parse(f, in.Text, lim)
		t.m[k] = res
	}
	return res
}
