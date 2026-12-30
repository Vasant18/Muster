package catalog

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

func mustBuiltin(t *testing.T) *Catalog {
	t.Helper()
	c, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestBuiltinFollowsCatalogSchema(t *testing.T) {
	sb, err := os.ReadFile("../../docs/architecture/formats/catalog.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(sb)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := data.ReadFile("data/catalog.json")
	if err := s.Validate(b); err != nil {
		t.Fatal(err)
	}
	c := mustBuiltin(t)
	if len(c.Servers) < 15 || len(c.Tools) < 20 || len(c.Standards) < 30 || len(c.Roles) < 3 {
		t.Fatalf("catalogue too small: %d servers, %d tools, %d rules, %d roles",
			len(c.Servers), len(c.Tools), len(c.Standards), len(c.Roles))
	}
}

func TestMatchServer(t *testing.T) {
	c := mustBuiltin(t)
	cases := []struct {
		k    MatchKind
		v    string
		want string
	}{
		{ByNPM, "@modelcontextprotocol/server-filesystem", "filesystem"},
		{ByNPM, "@ModelContextProtocol/Server-GitHub", "github"},
		{ByPyPI, "mcp-server-fetch", "fetch"},
		{ByDocker, "ghcr.io/github/github-mcp-server", "github"},
		{ByURLHost, "MCP.Slack.com", "slack"},
		{ByCommand, "/usr/local/bin/github-mcp-server", "github"},
		{ByCommand, `C:\tools\mcp-server-fetch.exe`, "fetch"},
	}
	for _, tc := range cases {
		s, ok := c.MatchServer(tc.k, tc.v)
		if !ok || s.Key != tc.want {
			t.Errorf("%s %q: got %q %v", tc.k, tc.v, s.Key, ok)
		}
	}
	for _, miss := range []struct {
		k MatchKind
		v string
	}{{ByNPM, "@modelcontextprotocol/server-filesystemx"}, {ByNPM, ""}, {ByURLHost, "evil.mcp.slack.com"},
		{ByPyPI, "@modelcontextprotocol/server-filesystem"}, {ByCommand, "fetch"}} {
		if s, ok := c.MatchServer(miss.k, miss.v); ok {
			t.Errorf("%s %q matched %s", miss.k, miss.v, s.Key)
		}
	}
	fs, _ := c.Server("filesystem")
	if !fs.NarrowableByArgs || len(fs.PerTool["write_file"]) != 1 {
		t.Error("filesystem entry")
	}
}

func TestLookups(t *testing.T) {
	c := mustBuiltin(t)
	if tl, ok := c.Tool("claude-code", "Bash"); !ok || tl.Classes[0] != model.ExecuteCode {
		t.Error("Bash")
	}
	if _, ok := c.Tool("claude-code", "bash"); ok {
		t.Error("tool names compare exactly")
	}
	if len(c.ToolsOf("gemini")) < 5 {
		t.Error("gemini tools")
	}
	for host, want := range map[string]bool{"api.openai.com": true, "API.Anthropic.com.": true, "x.openai.azure.com": true,
		"openai.azure.com.evil.example.com": false, "evilopenai.azure.com": false, "evilapi.openai.com": false} {
		if _, ok := c.AIDomain(host); ok != want {
			t.Errorf("AIDomain(%q) = %v", host, ok)
		}
	}
	if a, ok := c.AgentAction("anthropics/claude-code-action@v1"); !ok || a.OpenValues[0] != "*" {
		t.Error("agent action")
	}
	if _, ok := c.AgentAction("anthropics/claude-code-action-evil@v1"); ok {
		t.Error("prefix matched")
	}
	if l := c.Labels("MS-001"); len(l.All()) != 4 || l.OWASPAgentic[0] != "ASI01" {
		t.Errorf("labels %v", l)
	}
	if c.RoleFor([]model.Class{model.ExecuteCode, model.ReadPrivateData}).Name != "developer-assistant" ||
		c.RoleFor([]model.Class{model.ReadPrivateData}).Name != "reader" ||
		c.RoleFor([]model.Class{model.IngestUntrusted, model.CommunicateOut}).Name != "researcher" ||
		c.RoleFor(nil).Name != "assistant" {
		t.Error("roles")
	}
	for src, want := range map[string]bool{"https://github.com/anthropics/skills/pdf": true, "github.com/anthropics/skills": true,
		"github.com/anthropics/skills-evil": false, "github.com/anthropics/skills/../../evil/x": false, "": false} {
		if c.SkillSourceAllowed(src) != want {
			t.Errorf("SkillSourceAllowed(%q)", src)
		}
	}
	for _, r := range c.Roles {
		if !validRoleName(r.Name) {
			t.Errorf("role %q is not a safe shell word", r.Name)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	good := `{"schema":"muster.catalog/1.0","version":"1","servers":[{"key":"a","match":{"npm":["x"]},"classes":["persist"]}]}`
	if _, err := Parse([]byte(good)); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"newer major":     strings.Replace(good, "1.0", "2.0", 1),
		"unknown field":   strings.Replace(good, `"version"`, `"extra":1,"version"`, 1),
		"unknown class":   strings.Replace(good, "persist", "fly", 1),
		"no version":      strings.Replace(good, `"version":"1",`, "", 1),
		"duplicate key":   strings.Replace(good, `]}]}`, `]}]},{"key":"a","match":{"npm":["y"]},"classes":[]}]}`, 1),
		"duplicate match": strings.Replace(good, `"persist"]}]}`, `"persist"]},{"key":"b","match":{"npm":["X"]},"classes":[]}]}`, 1),
		"matches nothing": strings.Replace(good, `{"npm":["x"]}`, `{}`, 1),
		"tool class":      strings.Replace(good, `"classes":["persist"]`, `"classes":["persist"],"per_tool":{"t":["execute-code"]}`, 1),
		"reach":           strings.Replace(good, `"classes"`, `"reach":"moon","classes"`, 1),
		"trailing":        good + "{}",
	}
	for name, in := range bad {
		if in == good {
			t.Fatalf("%s: the test did not change the input", name)
		}
		_, err := Parse([]byte(in))
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		if name == "newer major" && !errors.Is(err, model.ErrNewerSchema) {
			t.Errorf("newer major: %v", err)
		}
	}
}

func TestStandardsAndRolesChecks(t *testing.T) {
	if checkStandards(map[string]Labels{"MS-001": {OWASPAgentic: []string{"AML.T0051"}}}) == nil {
		t.Error("ATLAS label in the agentic column accepted")
	}
	if checkStandards(map[string]Labels{"MS-1": {}}) == nil {
		t.Error("bad rule ID accepted")
	}
	if checkRoles([]Role{{Name: "a", All: []model.Class{model.Persist}}}) == nil {
		t.Error("roles without a catch-all accepted")
	}
	if checkRoles([]Role{{Name: "a b"}}) == nil {
		t.Error("unsafe role name accepted")
	}
}

func TestAgentProcessesAreChecked(t *testing.T) {
	good := `{"schema":"muster.catalog/1.0","version":"1","agent_processes":[{"tool":"a","name":"x"},{"tool":"a","name":"x","under":"/Y.app/"}]}`
	if _, err := Parse([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]string{
		"no tool":         strings.Replace(good, `"tool":"a","name":"x"}`, `"tool":"","name":"x"}`, 1),
		"no name":         strings.Replace(good, `"name":"x"}`, `"name":""}`, 1),
		"a path as name":  strings.Replace(good, `"name":"x"}`, `"name":"bin/x"}`, 1),
		"a Windows path":  strings.Replace(good, `"name":"x"}`, `"name":"bin\\x"}`, 1),
		"an exe":          strings.Replace(good, `"name":"x"}`, `"name":"x.exe"}`, 1),
		"a Windows under": strings.Replace(good, `"/Y.app/"`, `"\\Y.app\\"`, 1),
		"a repeat":        strings.Replace(good, `,"under":"/Y.app/"`, ``, 1),
		"an unknown key":  strings.Replace(good, `"name":"x"}`, `"name":"x","path":"/"}`, 1),
	} {
		if in == good {
			t.Fatalf("%s: the test did not change the input", name)
		}
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := Builtin()
	if err != nil || len(c.AgentProcesses) == 0 {
		t.Fatalf("the built-in catalogue names no agent programs: %v", err)
	}
}
