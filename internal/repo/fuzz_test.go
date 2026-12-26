package repo

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func FuzzScanWorkflow(f *testing.F) {
	for _, name := range []string{"risky.yml", "benign.yml", "claude-readme.yml", "codex-review.yml", "gemini-triage.yml"} {
		f.Add(fixture(&testing.T{}, name), "runs:\n  using: composite\n  steps:\n    - run: claude -p x\n")
	}
	f.Add("on: workflow_call\njobs:\n  a:\n    uses: ./.github/workflows/w.yml\n  b:\n    steps:\n      - uses: ./a\n", "runs: {using: composite, steps: [{uses: ./a}]}")
	f.Add("x: &a [*a]", "")
	f.Fuzz(func(t *testing.T, wf, action string) {
		files := map[string]string{".github/workflows/w.yml": wf, "a/action.yml": action, ".github/workflows/x.yml": wf}
		r1, r2 := scan(files), scan(files)
		if !reflect.DeepEqual(r1, r2) {
			t.Fatal("two scans of the same files differ")
		}
		for _, a := range agents(r1, model.CIAgent) {
			if _, ok := a.Modes[model.ModeCITriggers]; !ok {
				t.Fatal("a ci-agent without ci_triggers")
			}
			if _, ok := a.Modes[model.ModeCIPermissions]; !ok {
				t.Fatal("a ci-agent without ci_permissions")
			}
			for k := range a.Modes {
				if strings.Contains(k, "\n") || strings.Contains(k, "@") {
					t.Fatalf("mode key %q", k)
				}
			}
		}
	})
}

func FuzzCommands(f *testing.F) {
	f.Add("claude -p \"$(cat x)\" | tee y; npx -y @openai/codex exec 'a' `gemini`")
	f.Add("\"unclosed 'quote \\")
	f.Fuzz(func(t *testing.T, run string) {
		s := &scanner{cat: cat}
		_ = s.agentCommands(run)
		_ = secretNames(run)
		_ = checksAuthor(run)
		_ = scriptImports(run)
		_ = pythonImports(run)
	})
}

func FuzzAuthors(f *testing.F) {
	f.Add("alice@example.com\t" + strings.Repeat("a", 40) + "\n\n\"x\\303\"\n")
	f.Fuzz(func(t *testing.T, data string) {
		cs, _ := ParseAuthors([]byte(data))
		for _, c := range cs {
			for _, p := range c.Files {
				if strings.HasPrefix(p, "/") || p == ".." || strings.HasPrefix(p, "../") {
					t.Fatalf("path %q leaves the repository", p)
				}
			}
		}
	})
}
