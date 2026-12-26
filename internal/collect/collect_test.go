package collect_test

import (
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

type panics struct{}

func (panics) Name() string               { return "panics" }
func (panics) Version() string            { return "7" }
func (panics) Claims(f collect.File) bool { return true }
func (panics) Collect(collect.Input) collect.Result {
	var m map[string]int
	m["secret-file-text"] = 1 // a bug: write to a nil map
	return collect.Result{}
}

type fine struct{}

func (fine) Name() string             { return "fine" }
func (fine) Version() string          { return "1" }
func (fine) Claims(collect.File) bool { return true }
func (fine) Collect(in collect.Input) collect.Result {
	return collect.Result{Records: []model.Record{collect.Source(in, "fine", "1", parse.JSON, nil, false)}}
}

func input(t testing.TB, body string) collect.Input {
	return collecttest.Input(t, collecttest.Spec{Path: "/Users/u/x.json", Kind: "x/y", Scope: "user", User: "u"}, []byte(body))
}

func TestRunTurnsAPanicIntoANoteAndARefusedSource(t *testing.T) {
	in := input(t, "{}")
	res := collect.Run(panics{}, in)
	if len(res.Notes) != 1 || res.Notes[0].Rule != "MS-900" || res.Notes[0].Reason != collect.ReasonInternal {
		t.Fatalf("notes %+v", res.Notes)
	}
	if res.Notes[0].Source != collect.SourceID(in) || res.Notes[0].Path.Raw() != "/Users/u/x.json" {
		t.Errorf("the note names the file: %+v", res.Notes[0])
	}
	if len(res.Records) != 1 {
		t.Fatalf("records %+v", res.Records)
	}
	src, ok := res.Records[0].(*model.Source)
	if !ok || src.Parse != model.ParseRefused || src.Collector != "panics" || src.CollectorVersion != "7" {
		t.Errorf("the file is still listed, as refused: %+v", res.Records[0])
	}
	for _, n := range res.Notes {
		if strings.Contains(n.Message.Raw(), "secret-file-text") {
			t.Error("the note carries no content")
		}
	}
	collecttest.Check(t, res.Records, res.Notes)
}

func TestRunPassesAGoodResultThrough(t *testing.T) {
	res := collect.Run(fine{}, input(t, "{}"))
	if len(res.Records) != 1 || len(res.Notes) != 0 {
		t.Errorf("%+v", res)
	}
}

func TestTreeOf(t *testing.T) {
	in := input(t, `{"a":1}`)
	tree, n := collect.TreeOf(in, parse.JSON, parse.ConfigLimits(nil))
	if n != nil || tree == nil || tree.Root.Get("a") == nil {
		t.Fatalf("a good file parses: %+v %v", n, tree)
	}
	given := &parse.Tree{}
	in.Tree = given
	if tree, _ := collect.TreeOf(in, parse.JSON, parse.ConfigLimits(nil)); tree != given {
		t.Error("a tree the caller gave is used as it is")
	}
	bad := input(t, "{nope")
	tree, n = collect.TreeOf(bad, parse.JSON, parse.ConfigLimits(nil))
	if tree != nil || n == nil || n.Rule == "" || n.Source != collect.SourceID(bad) || n.Path.Raw() != "/Users/u/x.json" {
		t.Errorf("a refused file gives a note naming it: %+v", n)
	}
	meta := input(t, "")
	meta.File.Metadata = true
	if tree, n := collect.TreeOf(meta, parse.JSON, parse.ConfigLimits(nil)); tree != nil || n != nil {
		t.Error("a metadata-only file has nothing to parse")
	}
	meta.Text = nil
	meta.File.Metadata = false
	if tree, n := collect.TreeOf(meta, parse.JSON, parse.ConfigLimits(nil)); tree != nil || n != nil {
		t.Error("a file with no bytes has nothing to parse")
	}
}

func TestSourceParseStates(t *testing.T) {
	in := input(t, `{"a":1}`)
	tree, _ := collect.TreeOf(in, parse.JSON, parse.ConfigLimits(nil))
	if s := collect.Source(in, "c", "1", parse.JSON, tree, false); s.Parse != model.ParseOK || s.ID != collect.SourceID(in) {
		t.Errorf("ok: %+v", s)
	}
	if s := collect.Source(in, "c", "1", parse.JSON, tree, true); s.Parse != model.ParseRefused {
		t.Errorf("refused: %+v", s)
	}
	noted := &parse.Tree{Notes: []parse.Note{{Reason: parse.NoteCut}}}
	if s := collect.Source(in, "c", "1", parse.JSON, noted, false); s.Parse != model.ParseNotes {
		t.Errorf("notes: %+v", s)
	}
	in.File.Metadata = true
	if s := collect.Source(in, "c", "1", "", nil, false); s.Parse != model.ParseNotParsed {
		t.Errorf("metadata: %+v", s)
	}
}

func TestTreeNotesKeepOnlyWhatAReaderShouldSee(t *testing.T) {
	in := input(t, "{}")
	tree := &parse.Tree{Notes: []parse.Note{{Reason: parse.NoteCut, Line: 3, Pointer: "/a"}, {Reason: "duplicate-key"}}}
	ns := collect.TreeNotes(in, tree)
	if len(ns) != 1 || ns[0].Rule != "MS-900" || ns[0].Reason != parse.NoteCut || ns[0].Line != 3 {
		t.Errorf("%+v", ns)
	}
	if collect.TreeNotes(in, nil) != nil {
		t.Error("no tree, no notes")
	}
}

func TestProjectKey(t *testing.T) {
	for _, tc := range []struct{ p, user, want string }{
		{"/Users/alice/work/app", "alice", "~alice/work/app"},
		{"/home/alice/app", "alice", "~alice/app"},
		{`C:\Users\alice\app`, "alice", "~alice/app"},
		{"~/app", "alice", "~alice/app"},
		{"~", "alice", "~alice"},
		{"/Users/alice", "alice", "~alice"},
		{"/Users/alicia/app", "alice", "/Users/alicia/app"},
		{"/Users/alice2/app", "alice", "/Users/alice2/app"},
		{"/srv/app", "alice", "/srv/app"},
		{"/Users/alice/app", "", "/Users/alice/app"},
		{"  /srv/app  ", "alice", "/srv/app"},
	} {
		if got := collect.ProjectKey(tc.p, tc.user); got != tc.want {
			t.Errorf("ProjectKey(%q, %q) = %q, want %q", tc.p, tc.user, got, tc.want)
		}
	}
}

func TestProjectRootOfToolDirectories(t *testing.T) {
	for path, want := range map[string]string{
		"/Users/u/shop/.claude/settings.json":           "/Users/u/shop",
		"/Users/u/shop/.cursor/mcp.json":                "/Users/u/shop",
		"/Users/u/shop/.cursor/rules/style.mdc":         "/Users/u/shop",
		"/Users/u/shop/.vscode/mcp.json":                "/Users/u/shop",
		"/Users/u/shop/.codex/config.toml":              "/Users/u/shop",
		"/Users/u/shop/.github/copilot-instructions.md": "/Users/u/shop",
		"/Users/u/shop/.github/agents/review.md":        "/Users/u/shop",
		"/Users/u/shop/.mcp.json":                       "/Users/u/shop",
		"/Users/u/shop/AGENTS.md":                       "/Users/u/shop",
		`C:\Users\u\shop\.vscode\settings.json`:         "C:/Users/u/shop",
		"/Users/u/shop/sub/.cursor/mcp.json":            "/Users/u/shop/sub",
		"settings.json":                                 "",
	} {
		if got := collect.ProjectRoot(collect.File{Path: model.T(path)}); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	if got := collect.ProjectRoot(collect.File{Path: model.T("/x/.cursor/mcp.json"), Project: model.T("/given")}); got != "/given" {
		t.Errorf("a root the bundle gave must win: %q", got)
	}
}
