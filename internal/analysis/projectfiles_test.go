package analysis

import (
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

// A state file can list any folder, so what is the user's or the system's must
// stay cited wherever it lies.
func TestOnlyAProjectsOwnFilesAreLeftOutOfAnotherProjects(t *testing.T) {
	const (
		managed = "/etc/claude-code/managed-settings.json" // cited by the user context
		skill   = "~alice/.claude/skills/s/SKILL.md"       // cited by no context
		nested  = "/srv/q/sub/CLAUDE.md"
		theirs  = "/Users/bob/src/r/.mcp.json"
		own     = "/srv/p/.mcp.json"
		loose   = "/opt/loose.json"
	)
	id := func(s string) model.ID { return model.NewID("acme", model.KindContext, s) }
	agent := &model.Agent{Common: model.Common{ID: model.NewID("acme", model.KindAgent, "a"), Kind: model.KindAgent, Tenant: "acme"},
		OSUser: model.T("alice")}
	other := &model.Agent{Common: model.Common{ID: model.NewID("acme", model.KindAgent, "b"), Kind: model.KindAgent, Tenant: "acme"},
		OSUser: model.T("bob")}
	records := []model.Record{agent, other}
	context := func(a *model.Agent, project string, paths ...string) *model.Context {
		c := &model.Context{Common: model.Common{ID: id(string(a.ID) + project), Kind: model.KindContext, Tenant: "acme"},
			Agent: a.ID, Project: model.T(project)}
		for _, p := range paths {
			c.Evidence = append(c.Evidence, model.Evidence{Path: model.T(p)})
		}
		records = append(records, c)
		return c
	}
	context(agent, "", managed)
	p := context(agent, "/srv/p", own)
	for _, dir := range []string{"/srv/q", "/etc", "~alice", "~alice/.claude"} {
		context(agent, dir)
	}
	context(other, "~bob/src/r")
	w := newWorld(&Input{}, records)

	var ev []model.Evidence
	for _, path := range []string{managed, skill, nested, theirs, own, loose} {
		ev = append(ev, model.Evidence{Path: model.T(path)})
	}
	var got []string
	for _, e := range w.projectEvidence(w.ctxBy[p.ID], ev) {
		got = append(got, e.Path.Raw())
	}
	if want := []string{managed, skill, own, loose}; !slices.Equal(got, want) {
		t.Errorf("cited %v, want %v", got, want)
	}
}

// A state file can list folders anywhere: dot folders and Library hold projects
// too, and citing their files everywhere grows with the square of them.
func TestProjectsInHiddenAndLibraryFoldersKeepTheirOwnFiles(t *testing.T) {
	agent := &model.Agent{Common: model.Common{ID: model.NewID("acme", model.KindAgent, "a"), Kind: model.KindAgent, Tenant: "acme"},
		OSUser: model.T("alice")}
	records := []model.Record{agent}
	var p *model.Context
	for _, dir := range []string{"/srv/p", "~alice/.work/s", "~alice/Library/Mobile Documents/x", "~alice/AppData/Local/y"} {
		c := &model.Context{Common: model.Common{ID: model.NewID("acme", model.KindContext, dir), Kind: model.KindContext, Tenant: "acme"},
			Agent: agent.ID, Project: model.T(dir)}
		records = append(records, c)
		if p == nil {
			p = c
		}
	}
	w := newWorld(&Input{}, records)
	var ev []model.Evidence
	for _, path := range []string{"/srv/p/.mcp.json", "/Users/alice/.work/s/.mcp.json", "~/.work/s/CLAUDE.md",
		"/Users/alice/Library/Mobile Documents/x/CLAUDE.md", "~/AppData/Local/y/CLAUDE.md"} {
		ev = append(ev, model.Evidence{Path: model.T(path)})
	}
	if got := w.projectEvidence(w.ctxBy[p.ID], ev); len(got) != 1 || got[0].Path.Raw() != "/srv/p/.mcp.json" {
		t.Errorf("cited %+v", got)
	}
}

// A state file can list the folders a user's own settings live in.
func TestAUsersSettingsStayCitedThoughTheirFolderIsListed(t *testing.T) {
	agent := &model.Agent{Common: model.Common{ID: model.NewID("acme", model.KindAgent, "a"), Kind: model.KindAgent, Tenant: "acme"},
		OSUser: model.T("alice")}
	records := []model.Record{agent}
	var p *model.Context
	for _, dir := range []string{"/srv/p", "~alice/.claude/skills", "~alice/.copilot", "~alice/Library/Application Support/Code"} {
		c := &model.Context{Common: model.Common{ID: model.NewID("acme", model.KindContext, dir), Kind: model.KindContext, Tenant: "acme"},
			Agent: agent.ID, Project: model.T(dir)}
		records = append(records, c)
		if p == nil {
			p = c
		}
	}
	w := newWorld(&Input{}, records)
	var ev []model.Evidence
	for _, path := range []string{"/srv/p/.mcp.json", "~alice/.claude/skills/s/SKILL.md", "/Users/alice/.copilot/mcp-config.json",
		"~/Library/Application Support/Code/User/mcp.json"} {
		ev = append(ev, model.Evidence{Path: model.T(path)})
	}
	if got := w.projectEvidence(w.ctxBy[p.ID], ev); len(got) != len(ev) {
		t.Errorf("cited %+v", got)
	}
}
