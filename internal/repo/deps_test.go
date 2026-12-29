package repo

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestClassify(t *testing.T) {
	cases := map[string]Class{
		".github/workflows/ci.yml":          Workflow,
		".github/workflows/ci.yaml":         Workflow,
		".github/workflows/sub/ci.yml":      Skip,
		".github/actions/x/action.yml":      Action,
		"package.json":                      Manifest,
		"svc/requirements-dev.txt":          Manifest,
		"requirements/base.txt":             Manifest,
		"web/pnpm-lock.yaml":                Lock,
		"Dockerfile.prod":                   Dockerfile,
		".mcp.json":                         Config,
		".claude/settings.json":             Config,
		".cursor/mcp.json":                  Config,
		"AGENTS.md":                         Instructions,
		"src/app.py":                        Code,
		"web/src/index.ts":                  Code,
		".git/config":                       Skip,
		".git/hooks/pre-commit.py":          Skip,
		"sub/.git":                          Skip,
		"node_modules/langchain/index.js":   Skip,
		"web/node_modules/x/package.json":   Skip,
		"/etc/passwd":                       Skip,
		"../outside.py":                     Skip,
		"a/../../outside.py":                Skip,
		"README.md":                         Skip,
		".github/workflows/../../.git/HEAD": Skip,
	}
	for p, want := range cases {
		if got := Classify(p); got != want {
			t.Errorf("%s: %d, want %d", p, got, want)
		}
	}
}

func frameworkConf(r Result) map[string]model.Confidence {
	out := map[string]model.Confidence{}
	for _, a := range agents(r, model.FrameworkApp) {
		out[a.Tool] = a.Confidence
	}
	return out
}

func TestFrameworks(t *testing.T) {
	r := scan(map[string]string{
		"pyproject.toml":   "[project]\nname = \"app\"\ndependencies = [\"CrewAI>=0.80\", \"requests\"]\n[tool.poetry.dependencies]\npython = \"^3.12\"\nPydantic_AI = \"*\"\n",
		"src/crew.py":      "\"\"\"\nimport langchain  # inside a docstring\n\"\"\"\nimport os, crewai.tools as t\nfrom smolagents import CodeAgent\n",
		"web/package.json": `{"dependencies": {"@mastra/core": "^0.10.0"}, "devDependencies": {"typescript": "5"}}`,
		"web/src/a.ts":     "// import x from 'llamaindex'\nimport { Agent } from \"@openai/agents\";\nconst m = await import('@mastra/core/agent');\nconst s = '@anthropic-ai/claude-agent-sdk';\n",
		"tools/main.go":    "package main\n\nimport (\n\t\"fmt\"\n\tlc \"github.com/tmc/langchaingo/llms\"\n)\n",
		"go.mod":           "module example.com/app\n\nrequire (\n\tgithub.com/tmc/langchaingo v0.1.13\n)\n",
		"requirements.txt": "# tools\nllama-index==0.12.0 # pinned\n-r base.txt\n",
		"Dockerfile":       "FROM python:3.12\nRUN pip install --no-cache-dir \\\n    autogen-agentchat==0.4 && \\\n    echo done\n",
		"poetry.lock":      "[[package]]\nname = \"strands-agents\"\nversion = \"1.0\"\n",
	})
	want := map[string]model.Confidence{
		"crewai": model.Declared, "pydantic-ai": model.Inferred, "smolagents": model.Inferred, "mastra": model.Declared,
		"openai-agents": model.Inferred, "langchain": model.Declared, "llamaindex": model.Inferred, "autogen": model.Inferred,
		"strands-agents": model.Inferred,
	}
	got := frameworkConf(r)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected framework %s", k)
		}
	}
	for _, a := range agents(r, model.FrameworkApp) {
		if len(a.Evidence) == 0 || a.Evidence[0].Source == "" {
			t.Errorf("%s: no evidence", a.Tool)
		}
	}
}

func TestLockPackages(t *testing.T) {
	cases := []struct {
		file, data string
		want       []string
	}{
		{"package-lock.json", "{\n  \"packages\": {\n    \"node_modules/@langchain/core\": {\n    \"node_modules/a/node_modules/b\": {\n", []string{"@langchain/core", "b"}},
		{"yarn.lock", "\"@mastra/core@^0.1\", \"@mastra/core@^0.2\":\n  version \"0.2\"\nlodash@npm:^4:\n", []string{"@mastra/core", "lodash"}},
		{"pnpm-lock.yaml", "packages:\n\n  '@openai/agents@0.1.0':\n    resolution: x\n  /langchain/0.3.0:\n    x: y\n", []string{"@openai/agents", "langchain"}},
		{"uv.lock", "[[package]]\nname = \"Llama_Index\"\n", []string{"llama-index"}},
		{"go.sum", "github.com/tmc/langchaingo v0.1.13 h1:x=\n", []string{"github.com/tmc/langchaingo"}},
	}
	for _, c := range cases {
		var got []string
		for _, n := range lockPackages(c.file, []byte(c.data)) {
			got = append(got, n.name)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.file, got, c.want)
		}
	}
}

func TestConfigsAreSources(t *testing.T) {
	r := scan(map[string]string{".mcp.json": "{}", ".claude/settings.json": "{}", ".cursor/mcp.json": "{}"})
	n := 0
	for _, rec := range r.Records {
		if s, ok := rec.(*model.Source); ok && s.Parse == model.ParseNotParsed {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("sources %d", n)
	}
	var seen []string
	Scan(Input{Tenant: tenant, Repo: "r", Catalog: cat, Files: []File{{Path: ".mcp.json", Data: []byte("{}")}},
		Config: func(p string, _ []byte) ([]model.Record, []model.Note) { seen = append(seen, p); return nil, nil }})
	if !slices.Equal(seen, []string{".mcp.json"}) {
		t.Fatalf("config readers saw %v", seen)
	}
}

func TestAuthors(t *testing.T) {
	data := "alice@example.com\t" + strings.Repeat("a", 40) + "\n\n.github/workflows/agent.yml\n\"odd\\tname\\303\\251.yml\"\n" +
		"not a header\t1234\n.claude/settings.json\n" +
		"Bob@Example.com\t" + strings.Repeat("b", 64) + "\n\n.mcp.json\n../escape\n"
	cs, notes := ParseAuthors([]byte(data))
	if len(cs) != 2 || cs[0].Email != "alice@example.com" || cs[1].Email != "bob@example.com" {
		t.Fatalf("commits %+v", cs)
	}
	if !slices.Equal(cs[0].Files, []string{".github/workflows/agent.yml", "odd\tnameé.yml"}) || !slices.Equal(cs[1].Files, []string{".mcp.json"}) {
		t.Errorf("files %q %q", cs[0].Files, cs[1].Files)
	}
	if len(notes) != 1 || notes[0].Reason != "bad-line" || strings.Contains(notes[0].Message.Raw(), "1234") {
		t.Errorf("notes %+v", notes)
	}
}

func TestOwnersFromAuthors(t *testing.T) {
	r := scan(map[string]string{".github/workflows/risky.yml": fixture(t, "risky.yml")})
	cs, _ := ParseAuthors([]byte("alice@example.com\t" + strings.Repeat("c", 40) + "\n\n.github/workflows/risky.yml\n"))
	res := runWithAuthors(r, cs)
	for _, a := range res.Agents {
		if a.AgentKind == model.CIAgent && a.Owner == "" {
			t.Errorf("no owner from the authors file")
		}
	}
}
