package repo

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestChecksAuthor(t *testing.T) {
	cases := []struct {
		cond string
		want bool
	}{
		{"github.event.comment.author_association == 'OWNER'", true},
		{"contains(fromJSON('[\"OWNER\",\"MEMBER\"]'), github.event.comment.author_association)", true},
		{"${{ github.actor == 'alice' }}", true},
		{"github.event.comment.author_association != 'NONE'", false},
		{"always() || github.event.comment.author_association == 'OWNER'", false},
		{"!contains(github.event.comment.author_association, 'NONE')", false},
		{"contains(github.event.comment.body, '@claude')", false},
		{"", false},
	}
	for _, c := range cases {
		if got := checksAuthor(c.cond); got != c.want {
			t.Errorf("%q: %v", c.cond, got)
		}
	}
}

func TestSecretNames(t *testing.T) {
	cases := []struct {
		text string
		want []string
	}{
		{"${{ secrets.NPM_TOKEN }}", []string{"NPM_TOKEN"}},
		{"${{ secrets . Spaced }}", []string{"Spaced"}},
		{"${{ secrets['QUOTED'] }} ${{ secrets[\"DOUBLE\"] }}", []string{"QUOTED", "DOUBLE"}},
		{"${{ secrets[inputs.name] }}", []string{"*"}},
		{"${{ toJSON(secrets) }}", []string{"*"}},
		{"${{ SECRETS.upper }}", []string{"upper"}},
		{"${{ secrets.GITHUB_TOKEN }} ${{ github.token }}", nil},
		{"echo no secrets here; cat mysecrets.txt; x.secrets.y", nil},
	}
	for _, c := range cases {
		if got := secretNames(c.text); !slices.Equal(got, c.want) {
			t.Errorf("%q: %v, want %v", c.text, got, c.want)
		}
	}
}

func TestAgentCommands(t *testing.T) {
	s := &scanner{cat: cat}
	cases := []struct {
		run  string
		want []string
	}{
		{`claude -p "review this"`, []string{"claude-code"}},
		{"npx -y @anthropic-ai/claude-code@1.0.0 -p hi", []string{"claude-code"}},
		{"echo start && codex exec 'fix the build'", []string{"codex"}},
		{"OUT=$(gemini -p \"$PROMPT\")", []string{"gemini"}},
		{"sudo -E /usr/local/bin/claude --print x", []string{"claude-code"}},
		{"ANTHROPIC_MODEL=x \\\n  claude -p hi", []string{"claude-code"}},
		{"pnpm dlx @google/gemini-cli -p hi", []string{"gemini"}},
		{"uvx --from aider-chat aider --yes", []string{"aider"}},
		{"echo 'claude -p hi'", nil},
		{"npm install -g @anthropic-ai/claude-code", nil},
		{"# claude -p in a comment", nil},
		{"git log | grep claude", nil},
	}
	for _, c := range cases {
		var got []string
		for _, m := range s.agentCommands(c.run) {
			got = append(got, m.tool)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%q: %v, want %v", c.run, got, c.want)
		}
	}
}

func TestGuardInputs(t *testing.T) {
	job := func(with string) string {
		return "on: issue_comment\njobs:\n  j:\n    runs-on: x\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        with:\n" + with
	}
	cases := []struct{ name, with, key, want string }{
		{"open", "          allowed_non_write_users: \"*\"\n", "ci_input.allowed_non_write_users", "*"},
		{"list", "          allowed_non_write_users: alice,bob\n", "ci_input.allowed_non_write_users", "alice,bob"},
		{"odd case input name", "          Allowed_Non_Write_Users: '*'\n", "ci_input.allowed_non_write_users", "*"},
		{"value known only at run time", "          allowed_non_write_users: ${{ vars.USERS }}\n", "ci_input.allowed_non_write_users", ""},
		{"repeated input: every value", "          allowed_bots: x\n          allowed_bots: '*'\n", "ci_input.allowed_bots", "x,*"},
	}
	for _, c := range cases {
		as := agents(scan(map[string]string{".github/workflows/w.yml": job(c.with)}), model.CIAgent)
		if len(as) != 1 {
			t.Fatalf("%s: %d agents", c.name, len(as))
		}
		if got := mode(as[0], c.key); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// An attacker hides the agent where a scanner reading one file at a time
// would not see it.
func TestHiddenAgents(t *testing.T) {
	composite := `name: wrapper
inputs:
  users:
    default: alice
runs:
  using: composite
  steps:
    - uses: anthropics/claude-code-action@v1
      with:
        allowed_non_write_users: ${{ inputs.users }}
`
	t.Run("composite action", func(t *testing.T) {
		wf := "on: issue_comment\njobs:\n  j:\n    runs-on: x\n    steps:\n      - uses: ./.github/actions/wrapper\n        with:\n          users: \"*\"\n          token: ${{ secrets.NPM_TOKEN }}\n"
		r := scan(map[string]string{".github/workflows/w.yml": wf, ".github/actions/wrapper/action.yml": composite})
		as := agents(r, model.CIAgent)
		if len(as) != 1 {
			t.Fatalf("agents: %d", len(as))
		}
		a := as[0]
		if mode(a, "ci_input.allowed_non_write_users") != "*" || mode(a, "ci_secrets") != "NPM_TOKEN" ||
			mode(a, "ci_uses") != "./.github/actions/wrapper\nanthropics/claude-code-action@v1" {
			t.Errorf("modes %v", a.Modes)
		}
		if got := findings(r); !slices.Contains(got, "MS-072:critical") || !slices.Contains(got, "MS-070:critical") {
			t.Errorf("findings %v", got)
		}
	})
	t.Run("composite default", func(t *testing.T) {
		wf := "on: push\njobs:\n  j:\n    runs-on: x\n    steps:\n      - uses: ./.github/actions/wrapper\n"
		as := agents(scan(map[string]string{".github/workflows/w.yml": wf, ".github/actions/wrapper/action.yml": composite}), model.CIAgent)
		if len(as) != 1 || mode(as[0], "ci_input.allowed_non_write_users") != "alice" {
			t.Fatalf("agents %d", len(as))
		}
	})
	t.Run("composite calling itself", func(t *testing.T) {
		loop := "runs:\n  using: composite\n  steps:\n    - uses: ./a\n    - run: claude -p hi\n"
		wf := "on: push\njobs:\n  j:\n    runs-on: x\n    steps:\n      - uses: ./a\n"
		if as := agents(scan(map[string]string{".github/workflows/w.yml": wf, "a/action.yml": loop}), model.CIAgent); len(as) != 1 {
			t.Fatalf("agents %d", len(as))
		}
	})
	t.Run("reusable workflow", func(t *testing.T) {
		caller := "on: pull_request_target\njobs:\n  call:\n    if: github.actor == 'alice'\n    uses: ./.github/workflows/agent.yml\n    secrets:\n      token: ${{ secrets.DEPLOY_KEY }}\n"
		callee := "on: workflow_call\npermissions: write-all\njobs:\n  run:\n" + agentJob
		r := scan(map[string]string{".github/workflows/caller.yml": caller, ".github/workflows/agent.yml": callee})
		as := agents(r, model.CIAgent)
		if len(as) != 1 {
			t.Fatalf("agents: %d", len(as))
		}
		a := as[0]
		if mode(a, "ci_triggers") != "pull_request_target" || mode(a, "ci_secrets") != "DEPLOY_KEY" ||
			mode(a, "ci_guard") != "github.actor == 'alice'" || mode(a, "ci_permissions") != "write-all" {
			t.Errorf("modes %v", a.Modes)
		}
		if got := findings(r); !slices.Contains(got, "MS-070:critical") {
			t.Errorf("findings %v", got)
		}
	})
	t.Run("reusable workflow with its own trigger", func(t *testing.T) {
		caller := "on: issues\njobs:\n  call:\n    uses: ./.github/workflows/agent.yml\n"
		callee := "on: [workflow_call, push]\njobs:\n  run:\n" + agentJob
		as := agents(scan(map[string]string{".github/workflows/caller.yml": caller, ".github/workflows/agent.yml": callee}), model.CIAgent)
		var trig []string
		for _, a := range as {
			trig = append(trig, mode(a, "ci_triggers"))
		}
		slices.Sort(trig)
		if !slices.Equal(trig, []string{"issues", "workflow_call\npush"}) {
			t.Errorf("triggers %q", trig)
		}
	})
	t.Run("workflows calling each other", func(t *testing.T) {
		a := "on: workflow_call\njobs:\n  x:\n    uses: ./.github/workflows/b.yml\n  run:\n" + agentJob
		b := "on: workflow_call\njobs:\n  y:\n    uses: ./.github/workflows/a.yml\n"
		if as := agents(scan(map[string]string{".github/workflows/a.yml": a, ".github/workflows/b.yml": b}), model.CIAgent); len(as) == 0 {
			t.Fatal("no agent")
		}
	})
	t.Run("agent in a run step in a second job", func(t *testing.T) {
		wf := "on: issue_comment\njobs:\n  lint:\n    runs-on: x\n    steps:\n      - run: make lint\n  fix:\n    runs-on: x\n    env:\n      K: ${{ secrets.K }}\n    steps:\n      - run: |\n          npm i -g @anthropic-ai/claude-code\n          claude -p \"$BODY\"\n"
		as := agents(scan(map[string]string{".github/workflows/w.yml": wf}), model.CIAgent)
		if len(as) != 1 || !strings.HasSuffix(as[0].Name.Raw(), "#fix") || as[0].Confidence != model.Inferred || mode(as[0], "ci_secrets") != "K" {
			t.Fatalf("agents %d", len(as))
		}
	})
	t.Run("duplicate job ids", func(t *testing.T) {
		wf := "on: push\njobs:\n  j:\n" + agentJob + "  j:\n" + agentJob
		r := scan(map[string]string{".github/workflows/w.yml": wf})
		as := agents(r, model.CIAgent)
		if len(as) != 2 || as[0].ID == as[1].ID || !as[0].Ambiguous {
			t.Fatalf("agents %d", len(as))
		}
	})
}

func TestWorkflowLevelSecrets(t *testing.T) {
	wf := "on: push\nenv:\n  T: ${{ secrets.WF_TOKEN }}\njobs:\n  other:\n    env:\n      O: ${{ secrets.OTHER_JOB }}\n    steps: []\n  j:\n" + agentJob
	as := agents(scan(map[string]string{".github/workflows/w.yml": wf}), model.CIAgent)
	if len(as) != 1 || mode(as[0], "ci_secrets") != "WF_TOKEN" {
		t.Fatalf("secrets %q", mode(as[0], "ci_secrets"))
	}
}

func TestNoExpressionIsEvaluated(t *testing.T) {
	wf := "on: issue_comment\njobs:\n  j:\n    if: ${{ fromJSON('true') }}\n" + agentJob +
		"        with:\n          prompt: ${{ github.event.comment.body }}\n"
	as := agents(scan(map[string]string{".github/workflows/w.yml": wf}), model.CIAgent)
	if len(as) != 1 {
		t.Fatal("no agent")
	}
	for k, v := range as[0].Modes {
		if strings.Contains(v.Raw(), "comment.body") {
			t.Errorf("%s carries the prompt text", k)
		}
	}
}

func TestBrokenWorkflowIsNoted(t *testing.T) {
	r := scan(map[string]string{".github/workflows/w.yml": "on: [push\njobs: {"})
	if len(r.Notes) != 1 || r.Notes[0].Rule != "MS-900" || r.Notes[0].Path.Raw() != ".github/workflows/w.yml" || r.Notes[0].Source == "" {
		t.Fatalf("notes %+v", r.Notes)
	}
	big := strings.Repeat("a: [", 1) + strings.Repeat("x,", 5<<20) + "]"
	r = scan(map[string]string{".github/workflows/w.yml": big})
	if len(r.Notes) != 1 || r.Notes[0].Rule != "MS-902" {
		t.Fatalf("notes %+v", r.Notes)
	}
}
