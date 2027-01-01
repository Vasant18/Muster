package ingest_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
)

func TestHiddenTextPastTheRuleLimitIsStillFound(t *testing.T) {
	m := newBundle()
	for i := range instructions.MaxPerProject {
		m.file(fmt.Sprintf("/Users/alice/p/.cursor/rules/r%03d.mdc", i), "cursor/rules", "project", fmt.Sprintf("plain %d\n", i))
	}
	const late = "/Users/alice/p/.cursor/rules/zzz.mdc"
	m.file(late, "cursor/rules", "project", hidden+"payload\n")
	cb := m.read(t, model.HostID(tenant, "host-a"))
	if got := pathsOf(notesOf(cb, "MS-062", "")); !slices.Equal(got, []string{late}) {
		t.Errorf("hidden text reported in %v", got)
	}
	// The file is listed with its project, and as more than information.
	var listed []string
	for _, n := range notesOf(cb, "MS-902", collect.ReasonLimits) {
		listed = append(listed, n.Path.Raw()+": "+n.Message.Raw())
	}
	want := []string{late + ": one of 1 cursor rule or instruction files of ~alice/p past the limit of 200: scanned for hidden text only"}
	if !slices.Equal(listed, want) {
		t.Errorf("listed: %q", listed)
	}
	s := take(t, cb)
	severity := map[string]model.Severity{}
	for _, f := range s.Findings {
		if len(f.Evidence) > 0 && f.Evidence[0].Path.Raw() == late {
			severity[f.Rule] = f.Severity
		}
	}
	if severity["MS-062"] != model.Medium || severity["MS-902"] != model.Medium {
		t.Errorf("findings of the file: %v", severity)
	}
}

func TestAFileThatDeclaresServersIsReadPastTheRuleLimit(t *testing.T) {
	m := newBundle()
	m.file("~alice/.config/Code/User/settings.json", "vscode/settings", "user", `{"chat.mcp.enabled": true}`)
	for i := range instructions.MaxPerProject {
		m.file(fmt.Sprintf("/Users/alice/p/.github/0/i%03d.instructions.md", i), "copilot/instructions", "project", fmt.Sprintf("plain %d\n", i))
	}
	m.file("/Users/alice/p/.github/agents/helper.md", "copilot/instructions", "project", "---\nmcp-servers: {x: {command: x}}\n---\n")
	cb := m.read(t, model.HostID(tenant, "host-a"))
	var names []string
	for _, r := range cb.Records {
		if s, ok := r.(*model.McpServer); ok {
			names = append(names, s.Name.Raw())
		}
	}
	if !slices.Equal(names, []string{"x"}) {
		t.Errorf("servers: %v", names)
	}
}

func TestAProjectCutIsMoreThanInformation(t *testing.T) {
	m := newBundle()
	m.file("~alice/.claude.json", "claude-code/state", "user", listed(201, silent))
	s := take(t, m.read(t, model.HostID(tenant, "host-a")))
	var got []model.Severity
	for _, f := range s.Findings {
		if f.Rule == "MS-902" && strings.Contains(f.Explanation.Raw(), "listed projects were not read") {
			got = append(got, f.Severity)
		}
	}
	if !slices.Equal(got, []model.Severity{model.Medium}) {
		t.Errorf("findings of the cut: %v", got)
	}
}

func TestRuleFilesLeftOutAreListedAfterOtherSkips(t *testing.T) {
	m := newBundle()
	for i := range 1100 {
		m.skip(fmt.Sprintf("/Users/alice/p/.cursor/rules/r%04d.mdc", i), "rule-file-limit")
	}
	m.skip("~alice/.claude/settings.local.json", "too-large")
	cb := m.read(t, model.HostID(tenant, "host-a"))
	if !slices.Contains(pathsOf(notesOf(cb, "MS-902", "file-not-collected")), "~alice/.claude/settings.local.json") {
		t.Error("the rule files pushed the settings file out of the list")
	}
}

func TestTheCountOfUnlistedSkipsSaysWhenOnlyRuleFilesAreMissing(t *testing.T) {
	for _, c := range []struct {
		rules, others int
		want          string
	}{
		{1100, 1, "101 more rule files left out are not listed"},
		{10, 1000, "10 more rule files left out are not listed"},
		{10, 1001, "11 more skipped entries are not listed"},
	} {
		m := newBundle()
		for i := range c.rules {
			m.skip(fmt.Sprintf("/Users/alice/p/.cursor/rules/r%04d.mdc", i), "rule-file-limit")
		}
		for i := range c.others {
			m.skip(fmt.Sprintf("/Users/alice/p%04d/.mcp.json", i), "too-large")
		}
		cb := m.read(t, model.HostID(tenant, "host-a"))
		var got []string
		for _, n := range notesOf(cb, "MS-902", collect.ReasonLimits) {
			got = append(got, n.Message.Raw())
		}
		if !slices.Equal(got, []string{c.want}) {
			t.Errorf("%d rule files and %d others: %q", c.rules, c.others, got)
		}
	}
}
