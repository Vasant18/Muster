package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
)

const tn = "acme"

var host = model.HostID(tn, "host-a")

func testCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

func fileInput(path, kind, scope, user, content string) collect.Input {
	return collect.Input{Tenant: tn, Host: host, Trees: collect.NewTrees(), Text: []byte(content),
		File: collect.File{Path: model.T(path), Kind: kind, Scope: scope, User: model.T(user), SHA256: "ab" + string(rune('a'+len(path)%20)) + content}}
}

func agentOf(tool, user string) *model.Agent {
	id := model.AgentID(tn, host, tool, user, "user")
	return &model.Agent{Common: model.Common{ID: id, Kind: model.KindAgent, Tenant: tn}, Tool: tool, OSUser: model.T(user)}
}

func contextTools(recs []model.Record, agents map[model.ID]string) []string {
	var out []string
	for _, r := range recs {
		if c, ok := r.(*model.Context); ok {
			out = append(out, agents[c.Agent])
		}
	}
	slices.Sort(out)
	return out
}

func toolNames(user string, tools ...string) map[model.ID]string {
	m := map[model.ID]string{}
	for _, t := range tools {
		m[model.AgentID(tn, host, t, user, "user")] = t
	}
	return m
}

var allTools = []string{"claude-code", "codex", "gemini", "cline", "goose", "jetbrains-ai", "roo", "windsurf", "zed"}

func TestASharedFileGetsAContextForEveryOtherReader(t *testing.T) {
	r := &reader{opt: Options{Tenant: tn, Catalog: testCatalog(t)}, host: host}
	for _, tc := range []struct {
		name, path, kind, scope string
		want                    []string
	}{
		{"AGENTS.md of a project", "~alice/p/AGENTS.md", "codex/instructions", "project", []string{"cline", "goose", "jetbrains-ai", "roo", "windsurf", "zed"}},
		{"AGENTS.md in another case", "~alice/p/agents.md", "codex/instructions", "project", []string{"cline", "goose", "jetbrains-ai", "roo", "windsurf", "zed"}},
		{"CLAUDE.md", "~alice/p/CLAUDE.md", "claude-code/instructions", "project", []string{"jetbrains-ai", "windsurf", "zed"}},
		{"GEMINI.md", "~alice/p/GEMINI.md", "gemini/instructions", "project", []string{"zed"}},
		{"a file only its own tool reads", "~alice/p/.rules", "zed/instructions", "project", nil},
		{"a file nobody else reads", "~alice/p/.cursor/rules/a.mdc", "cursor/rules", "project", nil},
		{"a name that only ends like a row", "~alice/p/MYAGENTS.md", "codex/instructions", "project", nil},
	} {
		in := fileInput(tc.path, tc.kind, tc.scope, "alice", "text\n")
		got := contextTools(r.shareInstructionFile(in, "src_x"), toolNames("alice", allTools...))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: contexts for %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestASharedFileKeepsItsProjectAndSource(t *testing.T) {
	r := &reader{opt: Options{Tenant: tn, Catalog: testCatalog(t)}, host: host}
	in := fileInput("~alice/p/AGENTS.md", "codex/instructions", "project", "alice", "x\n")
	recs := r.shareInstructionFile(in, "src_x")
	if len(recs) == 0 {
		t.Fatal("no contexts")
	}
	for _, rec := range recs {
		c := rec.(*model.Context)
		if c.Project.Raw() != "~alice/p" || c.Tenant != tn || len(c.Evidence) != 1 || c.Evidence[0].Source != "src_x" || c.Evidence[0].Path.Raw() != "~alice/p/AGENTS.md" {
			t.Errorf("context %+v", c)
		}
		if c.ID != model.ContextID(tn, c.Agent, "~alice/p") {
			t.Errorf("context id %s", c.ID)
		}
	}
	user := r.shareInstructionFile(fileInput("~alice/.codex/AGENTS.md", "codex/instructions", "user", "alice", "y\n"), "src_y")
	for _, rec := range user {
		if c := rec.(*model.Context); !c.Project.IsZero() {
			t.Errorf("a user file made project %q", c.Project.Raw())
		}
	}
}

func TestSharingNeedsTheCatalogueAndAFileWithContent(t *testing.T) {
	in := fileInput("~alice/p/AGENTS.md", "codex/instructions", "project", "alice", "x\n")
	if got := (&reader{opt: Options{Tenant: tn}, host: host}).shareInstructionFile(in, "s"); got != nil {
		t.Errorf("no catalogue: %v", got)
	}
	in.File.Metadata = true
	if got := (&reader{opt: Options{Tenant: tn, Catalog: testCatalog(t)}, host: host}).shareInstructionFile(in, "s"); got != nil {
		t.Errorf("metadata only: %v", got)
	}
}

// A shared file makes a context only for an editor the bundle shows.
func TestSharedContextsOfEditorsThatAreNotThereAreDropped(t *testing.T) {
	r := &reader{opt: Options{Tenant: tn, Catalog: testCatalog(t)}, host: host}
	r.out.Collectors = map[string]string{}
	r.out.Records = append(r.out.Records, agentOf("windsurf", "alice"))
	r.run(fileInput("~alice/p/AGENTS.md", "codex/instructions", "project", "alice", "run it\n"))
	r.dropLoneContexts()
	got := contextTools(r.out.Records, toolNames("alice", allTools...))
	if !slices.Equal(got, []string{"windsurf"}) {
		t.Errorf("contexts of %v", got)
	}
}

func skillOf(a *model.Agent, dir, digest string) *model.Skill {
	return &model.Skill{Common: model.Common{ID: model.SkillID(tn, a.ID, dir, digest), Kind: model.KindSkill, Tenant: tn,
		Evidence: []model.Evidence{{Source: "src_s", Path: model.T(dir + "/SKILL.md")}}},
		Name: model.T("s"), Dir: model.T(dir), Digest: digest, Agent: a.ID}
}

func skillsOf(recs []model.Record) map[model.ID]*model.Skill {
	m := map[model.ID]*model.Skill{}
	for _, r := range recs {
		if s, ok := r.(*model.Skill); ok {
			m[s.ID] = s
		}
	}
	return m
}

func TestASharedSkillFolderIsCopiedToTheOtherEditorsOfTheUser(t *testing.T) {
	zed, cline, windsurf, bob := agentOf("zed", "alice"), agentOf("cline", "alice"), agentOf("windsurf", "alice"), agentOf("cline", "bob")
	orig := skillOf(zed, "~alice/.agents/skills/x", "d1")
	other := skillOf(zed, "~alice/.zed/skills/y", "d2")
	recs := []model.Record{zed, cline, bob, orig, other}
	r := &reader{opt: Options{Tenant: tn, Catalog: testCatalog(t)}, host: host}
	r.out.Records = slices.Clone(recs)
	r.shareSkills()
	n := 0
	for _, rec := range r.out.Records {
		if _, ok := rec.(*model.Skill); ok {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d skill records: the two it had and one copy", n)
	}
	got := skillsOf(r.out.Records)
	want := model.SkillID(tn, cline.ID, orig.Dir.Raw(), "d1")
	if len(got) != 3 || got[want] == nil || got[want].Agent != cline.ID || got[orig.ID] == nil || got[other.ID] == nil {
		t.Fatalf("skills %v", got)
	}
	if got[orig.ID].Agent != zed.ID {
		t.Error("the original changed hands")
	}
	for _, s := range got {
		if s.Agent == bob.ID || s.Agent == windsurf.ID {
			t.Errorf("a skill reached %s", s.Agent)
		}
	}
	got[want].Evidence[0].Line = 99
	if orig.Evidence[0].Line == 99 {
		t.Error("the copy shares its evidence with the original")
	}

	// The same records in another order give the same set.
	r2 := &reader{opt: Options{Tenant: tn, Catalog: testCatalog(t)}, host: host}
	r2.out.Records = slices.Clone(recs)
	slices.Reverse(r2.out.Records)
	r2.shareSkills()
	again := skillsOf(r2.out.Records)
	if len(again) != len(got) {
		t.Errorf("%d skills in another order, %d before", len(again), len(got))
	}
	for id := range got {
		if again[id] == nil {
			t.Errorf("%s missing in another order", id)
		}
	}
}

func TestASkillWithoutItsAgentIsNotCopied(t *testing.T) {
	zed, cline := agentOf("zed", "alice"), agentOf("cline", "alice")
	r := &reader{opt: Options{Tenant: tn, Catalog: testCatalog(t)}, host: host}
	r.out.Records = []model.Record{cline, skillOf(zed, "~alice/.agents/skills/x", "d1")}
	r.shareSkills()
	if n := len(skillsOf(r.out.Records)); n != 1 {
		t.Errorf("%d skills", n)
	}
}

// fakeEditors stands for the editor collectors: it makes an agent for each
// settings file and a skill for each skill file.
type fakeEditors struct{}

func (fakeEditors) Name() string    { return "fake-editors" }
func (fakeEditors) Version() string { return "1" }
func (fakeEditors) Claims(f collect.File) bool {
	return f.Kind == "zed/settings" || f.Kind == "cline/settings" || f.Kind == "zed/skill"
}

func (fakeEditors) Collect(in collect.Input) collect.Result {
	src := collect.Source(in, "fake-editors", "1", "json", nil, false)
	res := collect.Result{Records: []model.Record{src}}
	tool, kind, _ := strings.Cut(in.File.Kind, "/")
	user := in.File.User.Raw()
	agent := agentOf(tool, user)
	agent.Evidence = []model.Evidence{{Source: src.ID, Path: in.File.Path}}
	if kind == "settings" {
		res.Records = append(res.Records, agent)
		return res
	}
	dir := "~alice/.agents/skills/x"
	res.Records = append(res.Records, &model.Skill{Common: model.Common{ID: model.SkillID(tn, agent.ID, dir, in.File.SHA256), Kind: model.KindSkill, Tenant: tn,
		Confidence: model.Declared, Evidence: []model.Evidence{{Source: src.ID, Path: in.File.Path}}},
		Name: model.T("x"), Dir: model.T(dir), Digest: in.File.SHA256, Agent: agent.ID})
	return res
}

func withFakeEditors(t *testing.T) {
	t.Helper()
	old := collectors
	collectors = append([]collect.Collector{fakeEditors{}}, old...)
	t.Cleanup(func() { collectors = old })
}

func bundleOf(files ...[3]string) *bundle.Bundle {
	b := &bundle.Bundle{SHA256: strings.Repeat("c", 64)}
	b.Manifest = bundle.Manifest{Tenant: tn, BundleKind: "host", CollectedAt: "2027-01-08T10:00:00Z",
		Host: bundle.Host{Hostname: model.T("alice-mbp"), OS: "darwin", Arch: model.T("arm64"), Users: model.Texts("alice")}}
	for i, f := range files {
		sum := sha256.Sum256([]byte(f[0] + f[2]))
		scope := "user"
		if strings.Contains(f[0], "/p/") {
			scope = "project"
		}
		b.Manifest.Files = append(b.Manifest.Files, bundle.File{N: i, Path: model.T(f[0]), Kind: f[1], Scope: scope, User: model.T("alice"),
			SHA256: hex.EncodeToString(sum[:]), Size: int64(len(f[2])), Mode: "0600"})
		b.Files = append(b.Files, []byte(f[2]))
	}
	return b
}

func TestABundleSharesFilesWithTheEditorsItShows(t *testing.T) {
	withFakeEditors(t)
	al, err := catalog.AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	b := bundleOf(
		[3]string{"~alice/.config/zed/settings.json", "zed/settings", "{}"},
		[3]string{"~alice/.cline/settings.json", "cline/settings", "{}"},
		[3]string{"~alice/p/AGENTS.md", "codex/instructions", "run it\n"},
		[3]string{"~alice/.agents/skills/x/SKILL.md", "zed/skill", "---\nname: x\n---\n"},
	)
	out, err := Bundle(Options{Tenant: tn, Catalog: testCatalog(t), Allowlist: al}, host, "a.muster.tgz", b)
	if err != nil {
		t.Fatal(err)
	}
	names := toolNames("alice", allTools...)
	if got := contextTools(out.Records, names); !slices.Equal(got, []string{"cline", "zed"}) {
		t.Errorf("contexts of %v: one per editor the bundle shows, none for the tool that owns the file or for the others", got)
	}
	var owners []string
	for _, s := range skillsOf(out.Records) {
		owners = append(owners, names[s.Agent])
	}
	slices.Sort(owners)
	if !slices.Equal(owners, []string{"cline", "zed"}) {
		t.Errorf("the skill belongs to %v", owners)
	}
}
