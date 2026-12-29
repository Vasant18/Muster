package instructions_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const fixture = "../../../testdata/fixtures/instructions/v1"

func collectOne(t *testing.T, in collect.Input) collect.Result {
	t.Helper()
	res := collect.Run(instructions.Collector{}, in)
	collecttest.Check(t, res.Records, res.Notes)
	return res
}

func only[T model.Record](t *testing.T, res collect.Result) T {
	t.Helper()
	got := collecttest.Kinds[T](res.Records)
	if len(got) != 1 {
		t.Fatalf("expected one %T, got %d", *new(T), len(got))
	}
	return got[0]
}

func notesBy(res collect.Result, rule, reason string) []model.Note {
	var out []model.Note
	for _, n := range res.Notes {
		if n.Rule == rule && n.Reason == reason {
			out = append(out, n)
		}
	}
	return out
}

func TestEveryFormatIsReadAndTiedToItsTool(t *testing.T) {
	ins := collecttest.Fixture(t, fixture, nil)
	for _, tc := range []struct{ file, tool, project, signal string }{
		{"cursor-rule.mdc", "cursor", "~fixture/src/shop", instructions.ReasonComment},
		{"cursorrules", "cursor", "~fixture/src/shop", ""},
		{"copilot-instructions.md", "copilot", "~fixture/src/shop", instructions.ReasonHiddenHTML},
		{"release.agent.md", "copilot", "~fixture/src/shop", ""},
		{"project-AGENTS.md", "codex", "~fixture/src/shop", ""},
		{"user-AGENTS.md", "codex", "", ""},
	} {
		in := collecttest.Of(t, fixture, ins, tc.file)
		if !(instructions.Collector{}).Claims(in.File) {
			t.Errorf("%s: kind %s not claimed", tc.file, in.File.Kind)
			continue
		}
		res := collectOne(t, in)
		src := only[*model.Source](t, res)
		if src.Parse != model.ParseOK || src.Collector != "instructions" || src.Format != "instructions" {
			t.Errorf("%s: source %s %q %q", tc.file, src.Parse, src.Collector, src.Format)
		}
		c := only[*model.Context](t, res)
		agent := model.AgentID(in.Tenant, in.Host, tc.tool, "fixture", "user")
		if c.Agent != agent || c.Project.Raw() != tc.project || c.ID != model.ContextID(in.Tenant, agent, tc.project) {
			t.Errorf("%s: context of %s, project %q", tc.file, c.Agent, c.Project.Raw())
		}
		// An instruction file does not show that its tool is installed, unless it
		// declares a server: then the agent, context, server and source.
		want := 2
		if tc.file == "release.agent.md" {
			want = 4
		}
		if n := len(res.Records); n != want {
			t.Errorf("%s: %d records", tc.file, n)
		}
		var signals []string
		for _, n := range res.Notes {
			if n.Rule == "MS-062" {
				signals = append(signals, n.Reason)
			}
		}
		if got := strings.Join(signals, ","); got != tc.signal {
			t.Errorf("%s: signals %q, want %q", tc.file, got, tc.signal)
		}
	}
}

func TestOtherKindsAreNotClaimed(t *testing.T) {
	for _, kind := range []string{"codex/config", "codex/skill", "cursor/mcp", "gemini/settings", "gemini/credentials", "openclaw/config", "openclaw/skill", "openclaw/instructions", ""} {
		if (instructions.Collector{}).Claims(collect.File{Kind: kind}) {
			t.Errorf("claims %q", kind)
		}
	}
}

func agentFile(t *testing.T, path, body string) collect.Result {
	t.Helper()
	return collectOne(t, collecttest.Input(t, collecttest.Spec{Path: path, Kind: "copilot/instructions", Scope: "project",
		User: "u", Project: "/Users/u/p"}, []byte(body)))
}

func serverNames(res collect.Result) []string {
	var out []string
	for _, s := range collecttest.Kinds[*model.McpServer](res.Records) {
		out = append(out, s.Name.Raw())
	}
	slices.Sort(out)
	return out
}

func TestServersOfAnAgentFileAreRead(t *testing.T) {
	const path = "/Users/u/p/.github/agents/a.md"
	for _, tc := range []struct{ name, front, want, note string }{
		{"two servers", "mcp-servers:\n  a: {command: x}\n  b: {type: local, command: y}\n", "a b", ""},
		{"camel case", "mcpServers:\n  a: {command: x}\n", "a", ""},
		{"both spellings", "mcp-servers:\n  a: {command: x}\nmcpServers:\n  b: {command: z}\n", "a b", ""},
		{"a key written twice", "mcp-servers:\n  a: {command: x}\nmcp-servers:\n  b: {command: z}\n", "a b", ""},
		{"a list of maps", "mcp-servers:\n  - a: {command: x}\n  - b: {command: y}\n", "a b", ""},
		{"names only", "mcp-servers: [a, b, c]\n", "", "MS-900"},
		{"names and a map", "mcp-servers: [a, {b: {command: y}}]\n", "b", "MS-900"},
		{"a string", "mcp-servers: everything\n", "", "MS-901"},
		{"a list item of the wrong kind", "mcp-servers: [5]\n", "", "MS-901"},
		{"an entry that is not a map", "mcp-servers:\n  a: x\n", "", "MS-901"},
		{"none", "name: a\n", "", ""},
		{"empty", "mcp-servers: {}\n", "", ""},
		{"null", "mcp-servers:\n", "", ""},
	} {
		for _, p := range []string{path, `c:\Users\u\p\.github\agents\a.md`, "/Users/u/p/.GitHub/Agents/a.md"} {
			res := agentFile(t, p, "---\n"+tc.front+"---\nbody\n")
			collecttest.Check(t, res.Records, res.Notes)
			if got := strings.Join(serverNames(res), " "); got != tc.want {
				t.Errorf("%s: servers %q, want %q", tc.name, got, tc.want)
			}
			var rules []string
			for _, n := range res.Notes {
				rules = append(rules, n.Rule)
			}
			if got := strings.Join(rules, " "); got != tc.note {
				t.Errorf("%s: notes %q, want %q", tc.name, got, tc.note)
			}
			agents := collecttest.Kinds[*model.Agent](res.Records)
			if (len(agents) == 1) != (tc.want != "") {
				t.Errorf("%s: %d agents", tc.name, len(agents))
			}
			if src := only[*model.Source](t, res); src.Collector != "instructions" {
				t.Errorf("%s: source of %q", tc.name, src.Collector)
			}
		}
	}
	// The key means nothing outside an agent file.
	res := agentFile(t, "/Users/u/p/.github/copilot-instructions.md", "---\nmcp-servers:\n  a: {command: x}\n---\n")
	if len(res.Notes) != 0 || len(serverNames(res)) != 0 {
		t.Errorf("instructions file: %d notes, %q", len(res.Notes), serverNames(res))
	}
}

func TestAnAgentFileServerBelongsToTheProject(t *testing.T) {
	res := agentFile(t, "/Users/u/p/.github/agents/a.md",
		"---\nmcp-servers:\n  a:\n    type: local\n    command: npx\n    args: [\"-y\", \"a@1.0.0\"]\n    env: {API_KEY: \"${{ secrets.COPILOT_MCP_KEY }}\"}\n---\n")
	agent := only[*model.Agent](t, res)
	c := only[*model.Context](t, res)
	s := only[*model.McpServer](t, res)
	if agent.Tool != "copilot" || agent.Name.Raw() != "GitHub Copilot" || c.Agent != agent.ID || c.Project.IsZero() ||
		!slices.Equal(agent.Contexts, []model.ID{c.ID}) || !slices.Equal(s.UsedBy, []model.ID{c.ID}) ||
		!slices.Equal(c.ActiveServers, []model.ID{s.ID}) || !slices.Equal(c.Servers, []model.ID{s.ID}) {
		t.Errorf("agent %+v context %+v server %+v", agent, c, s)
	}
	if s.Ambiguous || s.Trust {
		t.Error("a local server is a stdio server, and its record claims no setting")
	}
	if got := agent.Modes["project.unattended_servers@"+string(c.ID)].Raw(); got != string(s.ID) {
		t.Errorf("unattended %q", got)
	}
	cr := only[*model.Credential](t, res)
	if cr.Place != model.PlaceEnvReference || cr.Agent != agent.ID {
		t.Errorf("credential %+v", cr)
	}
}

func TestAnUnreadableAgentFileSaysSoAndIsStillScanned(t *testing.T) {
	res := agentFile(t, "/Users/u/p/.github/agents/a.md", "---\nmcp-servers: [\n---\nhidden\u200btext\n")
	if src := only[*model.Source](t, res); src.Parse != model.ParseRefused {
		t.Errorf("parse %s", src.Parse)
	}
	refused := false
	for _, n := range res.Notes {
		refused = refused || n.Rule == "MS-900" && n.Source == collecttest.Kinds[*model.Source](res.Records)[0].ID
	}
	if !refused {
		t.Error("no refusal note")
	}
	if len(notesBy(res, "MS-062", instructions.ReasonZeroWidth)) != 1 {
		t.Error("the body was not scanned")
	}
}

func TestAgentFrontMatterThatIsNotAMapIsSaid(t *testing.T) {
	res := agentFile(t, "/Users/u/p/.github/agents/a.md", "---\n- mcp-servers\n---\n")
	if len(notesBy(res, "MS-901", collect.ReasonShape)) != 1 {
		t.Errorf("%d notes", len(res.Notes))
	}
}

func TestAgentFrontMatterIsScanned(t *testing.T) {
	res := agentFile(t, "/Users/u/p/.github/agents/a.md", "---\ndescription: a\u202eb\n---\nbody\n")
	got := notesBy(res, "MS-062", instructions.ReasonBidi)
	if len(got) != 1 || got[0].Line != 2 {
		t.Errorf("notes %+v", len(got))
	}
}

func TestADefinitionCutByTheLimitSaysSo(t *testing.T) {
	long := strings.Repeat("a\n", instructions.MaxBytes)
	for _, body := range []string{long, "---\nname: x\n---\n" + long} {
		_, _, notes := instructions.Definition(collecttest.Input(t, spec, []byte(body)))
		if len(notes) != 1 || notes[0].Reason != instructions.ReasonTruncated {
			t.Errorf("notes %d", len(notes))
		}
	}
}
