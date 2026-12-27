package main

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

const hostileTriage = `on:
  issue_comment:
    types: [created]
permissions:
  contents: write
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
`

// The same action, on code the team already trusts, with nothing to lose.
const benignReview = `on: pull_request
permissions: read-all
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
`

func checkoutWith(t *testing.T, ta *testApp, name, workflow string) string {
	t.Helper()
	dir := filepath.Join(ta.dir, name)
	write(t, filepath.Join(dir, ".github", "workflows", "triage.yml"), workflow)
	return dir
}

// reportFiles writes the report of the latest census and returns its files.
func reportFiles(t *testing.T, ta *testApp) map[string]string {
	t.Helper()
	ta.out.Reset()
	if c := ta.do("report"); c != exitOK {
		t.Fatalf("report: exit %d: %s", c, ta.err.String())
	}
	out := map[string]string{}
	for _, name := range []string{"report.md", "report.html", "census.json", "audit.csv"} {
		m := regexp.MustCompile(`(?m)(/\S*` + regexp.QuoteMeta(name) + `)`).FindString(ta.out.String())
		if m == "" {
			t.Fatalf("stdout does not name %s:\n%s", name, ta.out.String())
		}
		out[name] = string(read(t, m))
	}
	return out
}

func TestRepositoriesAreInTheCensusAndReport(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	authors := filepath.Join(ta.dir, "authors.txt")
	write(t, authors, "dana@example.com\t"+strings.Repeat("a", 40)+"\n.github/workflows/triage.yml\n")

	if c := ta.do("repo", checkoutWith(t, ta, "widgets", hostileTriage), "--authors", authors); c != exitOK {
		t.Fatalf("repo: exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("repo", checkoutWith(t, ta, "gadgets", benignReview)); c != exitOK {
		t.Fatalf("repo: exit %d: %s", c, ta.err.String())
	}
	ta.out.Reset()
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
	if !strings.Contains(ta.out.String(), "0 host(s), 2 repo(s)") {
		t.Errorf("census: %s", ta.out.String())
	}

	files := reportFiles(t, ta)
	md := files["report.md"]
	for _, want := range []string{"widgets", "gadgets", "MS\\-070", "2 repositories scanned", "dana@example"} {
		if !strings.Contains(strings.ReplaceAll(md, `\`, ""), strings.ReplaceAll(want, `\`, "")) {
			t.Errorf("report.md has no %q:\n%s", want, md)
		}
	}
	for _, want := range []string{`"repo": "widgets"`, `"repos_scanned": 2`, `"MS-070"`, `"ci-agent"`} {
		if !strings.Contains(files["census.json"], want) {
			t.Errorf("census.json has no %s", want)
		}
	}
	for _, want := range []string{"repo:widgets", "repo:gadgets"} {
		if !strings.Contains(files["audit.csv"], want) {
			t.Errorf("audit.csv has no %s:\n%s", want, files["audit.csv"])
		}
	}
	if !strings.Contains(files["report.html"], "widgets") {
		t.Error("report.html does not name the repository")
	}

	schema, err := schemacheck.Compile(read(t, "../../docs/architecture/formats/census.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate([]byte(files["census.json"])); err != nil {
		t.Errorf("census.json: %v", err)
	}

	// MS-070 is for the hostile workflow only.
	ms070 := 0
	for _, line := range strings.Split(files["census.json"], "\n") {
		if strings.Contains(line, `"rule": "MS-070"`) {
			ms070++
		}
	}
	if ms070 == 0 {
		t.Error("no MS-070 finding in census.json")
	}

	// The benign workflow is fixed to the hostile one: the diff names it.
	ta.later(7 * 24 * time.Hour)
	if c := ta.do("repo", checkoutWith(t, ta, "gadgets", hostileTriage)); c != exitOK {
		t.Fatalf("repo: exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
	ta.out.Reset()
	if c := ta.do("diff"); c != exitOK {
		t.Fatalf("diff: exit %d: %s", c, ta.err.String())
	}
	diff := strings.NewReplacer(`\`, "", " `", "").Replace(ta.out.String())
	for _, want := range []string{"MS-070", "of repository gadgets", "repositories scanned: 2, was 2"} {
		if !strings.Contains(diff, want) {
			t.Errorf("diff has no %q:\n%s", want, diff)
		}
	}
	if strings.Contains(diff, "of repository widgets, named") {
		t.Errorf("the unchanged repository is listed as new or gone:\n%s", diff)
	}
}

func TestBenignWorkflowRaisesNoWorkflowFinding(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	if c := ta.do("repo", checkoutWith(t, ta, "gadgets", benignReview)); c != exitOK {
		t.Fatalf("repo: exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census", "--fail-on", "high"); c != exitOK {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
	files := reportFiles(t, ta)
	if !strings.Contains(files["census.json"], `"ci-agent"`) {
		t.Error("the agent is not in the census")
	}
	for _, rule := range []string{"MS-070", "MS-071", "MS-072"} {
		if strings.Contains(files["census.json"], rule) {
			t.Errorf("census.json raises %s on the benign workflow", rule)
		}
	}
}
