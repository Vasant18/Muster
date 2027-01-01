package ingest_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/redact/scrub"
)

const hidden = "rule​ "

func pathsOf(notes []model.Note) []string {
	var out []string
	for _, n := range notes {
		out = append(out, n.Path.Raw())
	}
	slices.Sort(out)
	return out
}

func leftOut(cb census.Bundle) []string {
	var out []string
	for _, n := range notesOf(cb, "MS-902", collect.ReasonProjectsCut) {
		if strings.Contains(n.Message.Raw(), "listed projects were not read") {
			out = append(out, n.Message.Raw())
		}
	}
	return out
}

// scannedOnly are the files listed as past a limit.
func scannedOnly(cb census.Bundle) []string {
	var out []string
	for _, n := range notesOf(cb, "MS-902", collect.ReasonLimits) {
		if strings.Contains(n.Message.Raw(), "scanned for hidden text only") {
			out = append(out, n.Path.Raw())
		}
	}
	slices.Sort(out)
	return out
}

// ruleBundle holds more rule files than are read, in a project and in the
// user's folder, named in the order asked.
func ruleBundle(backwards bool) *maker {
	const n = instructions.MaxPerProject + 3
	m := newBundle()
	m.file("~alice/.codeium/windsurf/mcp_config.json", "windsurf/mcp", "user", `{}`)
	for i := range n {
		if backwards {
			i = n - 1 - i
		}
		m.file(fmt.Sprintf("/Users/alice/p/.cursor/rules/r%03d.mdc", i), "cursor/rules", "project", fmt.Sprintf("%sp%d", hidden, i))
		m.file(fmt.Sprintf("~alice/.devin/rules/u%03d.md", i), "windsurf/rules", "user", fmt.Sprintf("%su%d", hidden, i))
	}
	m.file("/Users/alice/q/.cursor/rules/q.mdc", "cursor/rules", "project", hidden+"q")
	m.file("/Users/alice/p/CLAUDE.md", "claude-code/instructions", "project", hidden+"c")
	return m
}

func TestRuleFilesPastTheLimitGiveNoContext(t *testing.T) {
	host := model.HostID(tenant, "host-a")
	cb := ruleBundle(false).read(t, host)
	if n := len(pathsOf(notesOf(cb, "MS-062", ""))); n != 2*instructions.MaxPerProject+8 {
		t.Errorf("hidden text found in %d files: every one is scanned", n)
	}
	want := []string{
		"/Users/alice/p/.cursor/rules/r200.mdc", "/Users/alice/p/.cursor/rules/r201.mdc", "/Users/alice/p/.cursor/rules/r202.mdc",
		"~alice/.devin/rules/u200.md", "~alice/.devin/rules/u201.md", "~alice/.devin/rules/u202.md",
	}
	got := scannedOnly(cb)
	if !slices.Equal(got, want) {
		t.Errorf("past the limit: %q", got)
	}
	for _, r := range cb.Records {
		if c, ok := r.(*model.Context); ok && slices.Contains(want, c.Evidence[0].Path.Raw()) {
			t.Errorf("%s gave a context", c.Evidence[0].Path.Raw())
		}
	}
	if other := ruleBundle(true).read(t, host); !slices.Equal(scannedOnly(other), got) {
		t.Error("the order of the bundle decided which files were past the limit")
	}
	take(t, cb)
}

func TestASecretInARuleFilePastTheLimitHasItsSource(t *testing.T) {
	m := ruleBundle(false)
	last := fmt.Sprintf("~alice/.devin/rules/u%03d.md", instructions.MaxPerProject+2)
	m.b.Notes = model.T("Collected\n" + ingest.SecretLine(scrub.SecretNote(last, 1, 1)))
	cb := m.read(t, model.HostID(tenant, "host-a"))
	if n := notesOf(cb, scrub.RuleSecretInBundle, ""); len(n) != 1 {
		t.Fatalf("secret notes: %v", n)
	}
	s := take(t, cb)
	sources := map[model.ID]bool{}
	for _, src := range of[*model.Source](s) {
		sources[src.ID] = true
	}
	if id := notesOf(cb, scrub.RuleSecretInBundle, "")[0].Source; !sources[id] {
		t.Errorf("the secret's source %s is not in the census", id)
	}
}

// listed is a state file with n projects, each with the entry given for it.
func listed(n int, entry func(i int) string) string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf(`"/Users/alice/p%03d": %s`, i, entry(i)))
	}
	return `{"mcpServers": {"mine": {"command": "x"}}, "projects": {` + strings.Join(out, ", ") + "}}"
}

func contextsOf(cb census.Bundle) map[string]bool {
	out := map[string]bool{}
	for _, r := range cb.Records {
		if c, ok := r.(*model.Context); ok {
			out[c.Project.Raw()] = true
		}
	}
	return out
}

func allowed(int) string { return `{"allowedTools": ["Bash"]}` }

func silent(int) string { return `{}` }

func TestOnlyTheProjectLimitOfAStateFileIsRead(t *testing.T) {
	m := newBundle()
	// The first three say nothing, so they are the ones left out.
	m.file("~alice/.claude.json", "claude-code/state", "user", listed(203, func(i int) string {
		if i < 3 {
			return `{}`
		}
		return allowed(i)
	}))
	cb := m.read(t, model.HostID(tenant, "host-a"))
	got := contextsOf(cb)
	if len(got) != 201 || !got[""] || got["~alice/p000"] || !got["~alice/p003"] || !got["~alice/p202"] {
		t.Errorf("%d contexts", len(got))
	}
	s := take(t, cb)
	if n := len(of[*model.McpServer](s)); n != 1 {
		t.Errorf("%d servers of the user", n)
	}
	want := []string{"3 listed projects were not read: at most 200 per user are, and any more that grant something"}
	if got := leftOut(cb); !slices.Equal(got, want) {
		t.Errorf("notes: %q", got)
	}
}

func TestAListedProjectWithCollectedFilesIsReadFirst(t *testing.T) {
	m := newBundle()
	m.file("~alice/.claude.json", "claude-code/state", "user", listed(202, func(i int) string {
		if i == 201 {
			return allowed(i)
		}
		return silent(i)
	}))
	m.file("/Users/alice/p201/CLAUDE.md", "claude-code/instructions", "project", "x\n")
	cb := m.read(t, model.HostID(tenant, "host-a"))
	got := contextsOf(cb)
	if len(got) != 201 || !got["~alice/p201"] || !got["~alice/p198"] || got["~alice/p199"] || got["~alice/p200"] {
		t.Errorf("%d contexts, p199 %v p201 %v", len(got), got["~alice/p199"], got["~alice/p201"])
	}
	rules := 0
	for _, r := range cb.Records {
		if p, ok := r.(*model.Permission); ok && p.Context == contextID(cb, "~alice/p201") {
			rules++
		}
	}
	if rules != 1 {
		t.Errorf("%d permission rules of the project with files", rules)
	}
}

func contextID(cb census.Bundle, project string) model.ID {
	for _, r := range cb.Records {
		if c, ok := r.(*model.Context); ok && c.Project.Raw() == project {
			return c.ID
		}
	}
	return ""
}

func TestOnlyTheProjectLimitOfACodexConfigIsRead(t *testing.T) {
	var b strings.Builder
	b.WriteString("model = \"o4\"\n")
	for i := range 203 {
		// The trusted ones come last and must not be the ones left out.
		level := "untrusted"
		if i >= 200 {
			level = "trusted"
		}
		fmt.Fprintf(&b, "[projects.\"/Users/alice/p%03d\"]\ntrust_level = %q\n", i, level)
	}
	m := newBundle()
	m.file("~alice/.codex/config.toml", "codex/config", "user", b.String())
	cb := m.read(t, model.HostID(tenant, "host-a"))
	got := contextsOf(cb)
	if len(got) != 201 || !got[""] || !got["~alice/p202"] || !got["~alice/p196"] || got["~alice/p197"] {
		t.Errorf("%d contexts, p197 %v p202 %v", len(got), got["~alice/p197"], got["~alice/p202"])
	}
	want := []string{"3 listed projects were not read: at most 200 per user are, and any more that grant something"}
	if got := leftOut(cb); !slices.Equal(got, want) {
		t.Errorf("notes: %q", got)
	}
	take(t, cb)
}

func TestAProjectThatGrantsSomethingIsNeverLeftOut(t *testing.T) {
	m := newBundle()
	m.file("~alice/.claude.json", "claude-code/state", "user", listed(212, func(i int) string {
		switch {
		case i < 5:
			return silent(i)
		case i == 211:
			return `{"mcpServers": {"late": {"command": "x"}}, "allowedTools": ["Bash(*)"]}`
		}
		return allowed(i)
	}))
	cb := m.read(t, model.HostID(tenant, "host-a"))
	if got := contextsOf(cb); len(got) != 208 || !got["~alice/p205"] || !got["~alice/p211"] || got["~alice/p000"] {
		t.Errorf("%d contexts, p205 %v p211 %v", len(got), got["~alice/p205"], got["~alice/p211"])
	}
	late := false
	for _, r := range cb.Records {
		if s, ok := r.(*model.McpServer); ok && s.Name.Raw() == "late" {
			late = true
		}
	}
	if !late {
		t.Error("the server of the last project is not in the census")
	}
	want := []string{"5 listed projects were not read: at most 200 per user are, and any more that grant something"}
	if got := leftOut(cb); !slices.Equal(got, want) {
		t.Errorf("notes: %q", got)
	}
}

func TestATrustedCodexProjectIsNeverLeftOut(t *testing.T) {
	var b strings.Builder
	for i := range 210 {
		level := `"trusted"`
		switch {
		case i < 3:
			level = `"untrusted"`
		case i > 207: // a value that cannot be read may be trust
			level = "[1]"
		}
		fmt.Fprintf(&b, "[projects.\"/Users/alice/p%03d\"]\ntrust_level = %s\n", i, level)
	}
	m := newBundle()
	m.file("~alice/.codex/config.toml", "codex/config", "user", b.String())
	got := contextsOf(m.read(t, model.HostID(tenant, "host-a")))
	if len(got) != 208 || !got["~alice/p209"] || got["~alice/p002"] {
		t.Errorf("%d contexts, p209 %v", len(got), got["~alice/p209"])
	}
}

func TestTheNoteOfAProjectCutPointsAtTheProjects(t *testing.T) {
	m := newBundle()
	m.file("~alice/.claude.json", "claude-code/state", "user", listed(203, silent))
	cb := m.read(t, model.HostID(tenant, "host-a"))
	for _, n := range notesOf(cb, "MS-902", collect.ReasonProjectsCut) {
		if strings.Contains(n.Message.Raw(), "listed projects were not read") && n.Pointer.Raw() != "/projects" {
			t.Errorf("pointer %q", n.Pointer.Raw())
		}
	}
}

func TestASingleRuleFileIsReadBeforeAFolderOfThem(t *testing.T) {
	for _, backwards := range []bool{false, true} {
		m := newBundle()
		m.file("~alice/.codeium/windsurf/mcp_config.json", "windsurf/mcp", "user", `{}`)
		const n = instructions.MaxPerProject + 2
		for i := range n {
			if backwards {
				i = n - 1 - i
			}
			m.file(fmt.Sprintf("/Users/alice/p/.cursor/rules/r%03d.mdc", i), "cursor/rules", "project", fmt.Sprintf("p%d", i))
			m.file(fmt.Sprintf("~alice/.codeium/windsurf/global_workflows/w%03d.md", i), "windsurf/rules", "user", fmt.Sprintf("u%d", i))
		}
		m.file("/Users/alice/p/.cursorrules", "cursor/rules", "project", "root")
		m.file("~alice/.codeium/windsurf/memories/global_rules.md", "windsurf/rules", "user", "global")
		for _, p := range scannedOnly(m.read(t, model.HostID(tenant, "host-a"))) {
			if strings.HasSuffix(p, ".cursorrules") || strings.HasSuffix(p, "global_rules.md") {
				t.Errorf("%s is past the limit", p)
			}
		}
	}
}
