package repo

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
)

const tenant = "acme"

var cat = func() *catalog.Catalog {
	c, err := catalog.Builtin()
	if err != nil {
		panic(err)
	}
	return c
}()

var now = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func scan(files map[string]string) Result {
	var fs []File
	for p, d := range files {
		fs = append(fs, File{Path: p, Data: []byte(d)})
	}
	return Scan(Input{Tenant: tenant, Repo: "example/app", Files: fs, Catalog: cat, Clock: clock.Fixed{T: now}})
}

func agents(r Result, k model.AgentKind) []*model.Agent {
	var out []*model.Agent
	for _, rec := range r.Records {
		if a, ok := rec.(*model.Agent); ok && a.AgentKind == k {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b *model.Agent) int { return strings.Compare(a.Name.Raw(), b.Name.Raw()) })
	return out
}

func mode(a *model.Agent, k string) string { return a.Modes[k].Raw() }

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/fixtures/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// findings runs analysis on the scan and lists rule:severity per finding.
func findings(r Result) []string {
	res := analysis.Run(analysis.Input{Records: r.Records, Notes: r.Notes, Catalog: cat, Weights: analysis.DefaultWeights(), Now: now})
	var out []string
	for _, f := range res.Findings {
		if strings.HasPrefix(f.Rule, "MS-07") {
			out = append(out, f.Rule+":"+f.Severity.Name())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestRiskyWorkflowAndItsLookAlike(t *testing.T) {
	r := scan(map[string]string{".github/workflows/risky.yml": fixture(t, "risky.yml")})
	as := agents(r, model.CIAgent)
	if len(as) != 1 {
		t.Fatalf("agents: %d", len(as))
	}
	a := as[0]
	want := map[string]string{
		"ci_triggers": "issue_comment", "ci_permissions": "contents: write", "ci_secrets": "ANTHROPIC_API_KEY\nNPM_TOKEN",
		"ci_uses": "actions/checkout@v4\nanthropics/claude-code-action@v1", "ci_input.allowed_non_write_users": "*",
	}
	for k, v := range want {
		if got := mode(a, k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if _, ok := a.Modes[model.ModeCIGuard]; ok {
		t.Error("risky workflow has no guard")
	}
	if a.Tool != "anthropics/claude-code-action" || a.ToolVersion.Raw() != "v1" || a.Confidence != model.Declared {
		t.Errorf("tool %q %q %s", a.Tool, a.ToolVersion.Raw(), a.Confidence)
	}
	got := findings(r)
	if !slices.Equal(got, []string{"MS-070:critical", "MS-071:high", "MS-072:critical", "MS-073:medium"}) {
		t.Errorf("risky findings %v", got)
	}

	b := scan(map[string]string{".github/workflows/benign.yml": fixture(t, "benign.yml")})
	if n := len(agents(b, model.CIAgent)); n != 1 {
		t.Fatalf("look-alike agents: %d", n)
	}
	if got := findings(b); len(got) != 0 {
		t.Errorf("look-alike findings %v", got)
	}
}

func TestReadmeFixtures(t *testing.T) {
	cases := []struct {
		file, tool, triggers, perms, guard string
		rules                              []string
	}{
		{"claude-readme.yml", "anthropics/claude-code-action",
			"issue_comment\npull_request_review_comment\nissues\npull_request_review",
			"contents: read\npull-requests: read\nissues: read\nid-token: write\nactions: read", "",
			[]string{"MS-070:critical", "MS-071:high", "MS-073:medium"}},
		{"codex-review.yml", "openai/codex", "pull_request", "contents: read", "", []string{"MS-073:medium"}},
		{"gemini-triage.yml", "google-github-actions/run-gemini-cli", "issues", "contents: read\nissues: write",
			"contains(fromJSON('[\"OWNER\", \"MEMBER\", \"COLLABORATOR\"]'), github.event.issue.author_association)",
			[]string{"MS-070:high", "MS-071:high", "MS-073:medium"}},
	}
	for _, c := range cases {
		r := scan(map[string]string{".github/workflows/" + c.file: fixture(t, c.file)})
		as := agents(r, model.CIAgent)
		if len(as) != 1 {
			t.Fatalf("%s: %d agents", c.file, len(as))
		}
		a := as[0]
		if !strings.HasPrefix(a.Tool, c.tool) || mode(a, "ci_triggers") != c.triggers || mode(a, "ci_permissions") != c.perms ||
			mode(a, "ci_guard") != c.guard {
			t.Errorf("%s: tool %q triggers %q perms %q guard %q", c.file, a.Tool, mode(a, "ci_triggers"), mode(a, "ci_permissions"), mode(a, "ci_guard"))
		}
		if got := findings(r); !slices.Equal(got, c.rules) {
			t.Errorf("%s: findings %v, want %v", c.file, got, c.rules)
		}
		if len(r.Notes) != 0 {
			t.Errorf("%s: notes %v", c.file, r.Notes)
		}
	}
}

const agentJob = `
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
`

func TestPermissionsInheritance(t *testing.T) {
	cases := []struct{ name, wf, job, want string }{
		{"neither set", "", "", "unset"},
		{"workflow map", "permissions:\n  contents: read\n", "", "contents: read"},
		{"workflow read-all", "permissions: read-all\n", "", "read-all"},
		{"workflow write-all", "permissions: write-all\n", "", "write-all"},
		{"workflow empty map", "permissions: {}\n", "", "{}"},
		{"workflow null", "permissions:\n", "", "unset"},
		{"job overrides workflow", "permissions: write-all\n", "    permissions:\n      contents: read\n", "contents: read"},
		{"job overrides read-all", "permissions: read-all\n", "    permissions:\n      issues: write\n", "issues: write"},
		{"job empty map", "permissions: write-all\n", "    permissions: {}\n", "{}"},
		{"job only", "", "    permissions: read-all\n", "read-all"},
		{"job null falls back to nothing", "permissions: read-all\n", "    permissions:\n", "unset"},
		{"nested value kept as unknown", "permissions:\n  contents: [read]\n", "", "contents: ?"},
		{"odd case keys", "Permissions:\n  contents: read\n", "", "contents: read"},
		{"repeated key: the writing one", "permissions: read-all\npermissions: write-all\n", "", "write-all"},
		{"repeated key: the writing one first", "permissions: write-all\npermissions: read-all\n", "", "write-all"},
		{"repeated scope: both lines", "permissions:\n  contents: read\n  contents: write\n", "", "contents: read\ncontents: write"},
		{"anchor and alias", "x: &p\n  contents: read\npermissions: *p\n", "", "contents: read"},
	}
	for _, c := range cases {
		src := "on: issue_comment\n" + c.wf + "jobs:\n  j:\n" + c.job + agentJob
		as := agents(scan(map[string]string{".github/workflows/w.yml": src}), model.CIAgent)
		if len(as) != 1 {
			t.Fatalf("%s: %d agents", c.name, len(as))
		}
		if got := mode(as[0], "ci_permissions"); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestReusableWorkflowPermissions(t *testing.T) {
	callee := func(perms string) string {
		return "on: workflow_call\n" + perms + "jobs:\n  run:\n" + agentJob
	}
	cases := []struct{ name, caller, callee, want string }{
		{"callee inherits caller job", "    permissions:\n      contents: write\n", callee(""), "contents: write"},
		{"callee lowers", "    permissions: write-all\n", callee("permissions: read-all\n"), "read-all"},
		{"callee cannot raise", "    permissions: read-all\n", callee("permissions: write-all\n"), "read-all"},
		{"both unset", "", callee(""), "unset"},
	}
	for _, c := range cases {
		caller := "on: issue_comment\njobs:\n  call:\n" + c.caller + "    uses: ./.github/workflows/callee.yml\n    secrets: inherit\n"
		as := agents(scan(map[string]string{".github/workflows/caller.yml": caller, ".github/workflows/callee.yml": c.callee}), model.CIAgent)
		if len(as) != 1 {
			t.Fatalf("%s: %d agents", c.name, len(as))
		}
		a := as[0]
		if got := mode(a, "ci_permissions"); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if mode(a, "ci_triggers") != "issue_comment" || !strings.Contains(a.Name.Raw(), "caller.yml#call > ") {
			t.Errorf("%s: triggers %q name %q", c.name, mode(a, "ci_triggers"), a.Name.Raw())
		}
	}
}

func TestTriggers(t *testing.T) {
	cases := []struct{ name, on, want string }{
		{"string", "on: push", "push"},
		{"quoted", "on: 'issue_comment'", "issue_comment"},
		{"list", "on: [push, Issue_Comment]", "push\nissue_comment"},
		{"map", "on:\n  pull_request_target:\n    types: [opened]\n  schedule:\n    - cron: '0 0 * * *'", "pull_request_target\nschedule"},
		{"upper case key", "On: issues", "issues"},
		{"repeated on: every value", "on: push\non: issue_comment", "push\nissue_comment"},
		{"merge key", "base: &b\n  issue_comment: {}\non:\n  <<: *b\n  push: {}", "push\nissue_comment"},
		{"no on", "name: x", ""},
	}
	for _, c := range cases {
		as := agents(scan(map[string]string{".github/workflows/w.yml": c.on + "\njobs:\n  j:\n" + agentJob}), model.CIAgent)
		if len(as) != 1 {
			t.Fatalf("%s: %d agents", c.name, len(as))
		}
		if got := mode(as[0], "ci_triggers"); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestWorkflowRunChain(t *testing.T) {
	files := map[string]string{
		".github/workflows/ci.yml":     "name: CI\non: pull_request_target\njobs:\n  build:\n    runs-on: x\n    steps:\n      - run: make\n",
		".github/workflows/second.yml": "name: Second\non:\n  workflow_run:\n    workflows: [CI]\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: make\n",
		".github/workflows/agent.yml": "on:\n  workflow_run:\n    workflows: [\"Second\"]\n    types: [completed]\npermissions: read-all\njobs:\n  j:\n" + agentJob +
			"        with:\n          anthropic_api_key: ${{ secrets.KEY }}\n",
	}
	as := agents(scan(files), model.CIAgent)
	if len(as) != 1 {
		t.Fatalf("agents: %d", len(as))
	}
	if got := mode(as[0], "ci_triggers"); got != "workflow_run\nworkflow_run:pull_request_target" {
		t.Errorf("triggers %q", got)
	}
	if got := findings(scan(files)); !slices.Contains(got, "MS-070:critical") {
		t.Errorf("findings %v", got)
	}
}

func runWithAuthors(r Result, cs []analysis.Commit) analysis.Result {
	return analysis.Run(analysis.Input{Records: r.Records, Catalog: cat, Weights: analysis.DefaultWeights(), Authors: cs, Now: now})
}
