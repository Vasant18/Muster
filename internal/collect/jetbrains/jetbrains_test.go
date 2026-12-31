package jetbrains_test

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/jetbrains"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const (
	fixtures = "../../../testdata/fixtures/jetbrains/"
	home     = "/Users/fixture"
	support  = home + "/Library/Application Support/JetBrains/"
)

func secret() string { return "zq" + strings.Repeat("7h", 14) }

func placeholder() string { return "MUSTER-" + "REDACTED-l32-" + strings.Repeat("ab", 6) }

func collectOne(t *testing.T, in collect.Input) collect.Result {
	t.Helper()
	res := collect.Run(jetbrains.Collector{}, in)
	collecttest.Check(t, res.Records, res.Notes)
	for _, n := range res.Notes {
		if n.Reason == collect.ReasonInternal {
			t.Fatalf("%s: the collector failed", in.File.Path.Raw())
		}
	}
	return res
}

func input(t *testing.T, body string) collect.Input {
	t.Helper()
	return collecttest.Input(t, collecttest.Spec{Path: home + "/.jetbrains/acp.json", Kind: jetbrains.KindACP, Scope: "user", User: "fixture"}, []byte(body))
}

func marker(t *testing.T, path string) collect.Input {
	t.Helper()
	in := collecttest.Input(t, collecttest.Spec{Path: path, Kind: jetbrains.KindProduct, Scope: "user", User: "fixture", Metadata: true}, nil)
	in.Text = nil
	return in
}

func acp(t *testing.T, body string) collect.Result {
	t.Helper()
	return collectOne(t, input(t, body))
}

func mcp(t *testing.T, members string) collect.Result {
	t.Helper()
	return acp(t, `{"default_mcp_settings":{`+members+`}}`)
}

func all(t *testing.T, ins []collect.Input) collect.Result {
	t.Helper()
	var out collect.Result
	for _, in := range ins {
		if !(jetbrains.Collector{}).Claims(in.File) {
			continue
		}
		res := collectOne(t, in)
		out.Records = append(out.Records, res.Records...)
		out.Notes = append(out.Notes, res.Notes...)
	}
	return out
}

func kinds[T model.Record](r collect.Result) []T { return collecttest.Kinds[T](r.Records) }

func rules(r collect.Result) []string {
	var out []string
	for _, p := range kinds[*model.Permission](r) {
		out = append(out, string(p.Decision)+" "+p.Rule.Raw())
	}
	slices.Sort(out)
	return out
}

func agents(r collect.Result) []string {
	var out []string
	for _, a := range kinds[*model.Agent](r) {
		out = append(out, a.Tool)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func names(r collect.Result) []string {
	var out []string
	for _, a := range kinds[*model.Agent](r) {
		out = append(out, a.Name.Raw())
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func modes(r collect.Result, name string) []string {
	var out []string
	for _, a := range kinds[*model.Agent](r) {
		for k, v := range a.Modes {
			if _, rest, _ := strings.Cut(k, "."); rest == name {
				out = append(out, v.Raw())
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func messages(r collect.Result) string {
	var b strings.Builder
	for _, n := range r.Notes {
		b.WriteString(n.Rule + " " + n.Reason + " " + n.Pointer.Raw() + " " + n.Message.Raw())
		for _, k := range n.Keys {
			b.WriteString(" " + k.Raw())
		}
		b.WriteString("\n")
	}
	return b.String()
}

func dump(t *testing.T, r collect.Result) string {
	t.Helper()
	b, err := json.Marshal(r.Records)
	if err != nil {
		t.Fatal(err)
	}
	n, err := json.Marshal(r.Notes)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + string(n)
}

func want(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

func has(t *testing.T, what, got string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(got, p) {
			t.Errorf("%s: %q lacks %q", what, got, p)
		}
	}
}

func TestLayout(t *testing.T) {
	r := all(t, collecttest.Fixture(t, fixtures+"2025", nil))
	want(t, "agents", names(r), []string{"ACP agent My Agent", "JetBrains AI Assistant"})
	want(t, "rules", rules(r), []string{"allow mcp__idea__execute_terminal_command", "allow mcp__idea__get_file_text_by_path"})
	want(t, "custom", modes(r, model.ModeACPCustomMCP), []string{"true"})
	want(t, "idea", modes(r, model.ModeACPIdeaMCP), []string{"true"})
	want(t, "command", modes(r, model.ModeACPCommand), []string{"My Agent uvx some-agent"})
	if len(kinds[*model.McpServer](r)) != 0 {
		t.Error("an outside agent is not a server")
	}
	var creds []string
	for _, c := range kinds[*model.Credential](r) {
		creds = append(creds, string(c.Place)+" "+c.KeyName.Raw())
	}
	want(t, "creds", creds, []string{"env-reference API_KEY"})
}

func TestIdeaMcpAllowListBecomesPermissions(t *testing.T) {
	every := []string{"allow mcp__idea__*"}
	for name, tc := range map[string]struct {
		body string
		want []string
	}{
		"no list":            {`"use_idea_mcp":true`, every},
		"null list":          {`"use_idea_mcp":true,"idea_mcp_allowed_tools":null`, every},
		"a word":             {`"use_idea_mcp":true,"idea_mcp_allowed_tools":"run"`, every},
		"a number inside":    {`"use_idea_mcp":true,"idea_mcp_allowed_tools":[7,"a"]`, []string{"allow mcp__idea__*", "allow mcp__idea__a"}},
		"empty list":         {`"use_idea_mcp":true,"idea_mcp_allowed_tools":[]`, nil},
		"names are cleaned":  {`"use_idea_mcp":true,"idea_mcp_allowed_tools":["a b(c)"]`, []string{"allow mcp__idea__a_b_c_"}},
		"switch unreadable":  {`"use_idea_mcp":"yes"`, every},
		"off":                {`"use_idea_mcp":false,"idea_mcp_allowed_tools":["a"]`, nil},
		"off then on":        {`"use_idea_mcp":false,"use_idea_mcp":true`, every},
		"list, no switch":    {`"idea_mcp_allowed_tools":["a"]`, []string{"allow mcp__idea__a"}},
		"nothing":            {``, nil},
		"one list, one none": {`"use_idea_mcp":true,"idea_mcp_allowed_tools":["a"],"idea_mcp_allowed_tools":["b"]`, []string{"allow mcp__idea__a", "allow mcp__idea__b"}},
	} {
		want(t, name, rules(mcp(t, tc.body)), tc.want)
	}
	want(t, "settings of the wrong kind", rules(acp(t, `{"default_mcp_settings":true}`)), every)
	has(t, "said", messages(acp(t, `{"default_mcp_settings":true}`)), "MS-901")
	has(t, "said", messages(mcp(t, `"use_custom_mcp":1`)), "MS-901")
}

func TestNoXmlFileIsRead(t *testing.T) {
	al, err := catalog.AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range al.Entries {
		if !strings.HasPrefix(e.Kind, "jetbrains/") {
			if strings.HasSuffix(e.Path, ".xml") || strings.HasSuffix(e.Path, ".jar") {
				t.Errorf("%s %s", e.Kind, e.Path)
			}
			continue
		}
		if strings.HasSuffix(e.Path, ".xml") || strings.HasSuffix(e.Path, ".jar") {
			n++
			if !e.Credential || e.Format != "text" || e.Kind != jetbrains.KindProduct {
				t.Errorf("%s %s would be read", e.Kind, e.Path)
			}
		}
	}
	if n == 0 {
		t.Error("nothing shows the assistant")
	}
	// Even with content, a marker is not parsed.
	in := marker(t, support+"IntelliJIdea2025.3/options/llm.mcpServers.xml")
	in.Text = []byte(`<x command="` + secret() + `"/>`)
	if strings.Contains(dump(t, collectOne(t, in)), secret()) {
		t.Error("content was used")
	}
}

func TestMcpNotReadIsSaidPerProductFolder(t *testing.T) {
	said := func(r collect.Result) []string {
		var out []string
		for _, n := range r.Notes {
			if n.Reason == jetbrains.ReasonMCPNotRead {
				out = append(out, n.Rule+" "+n.Message.Raw())
			}
		}
		return out
	}
	ins := collecttest.Fixture(t, fixtures+"2025", nil)
	for range 2 {
		got := said(all(t, ins))
		if len(got) != 1 {
			t.Fatalf("said %d times: %q", len(got), got)
		}
		has(t, "count", got[0], "MS-900", "2 IDE product folders", "not a statement that it has none")
		slices.Reverse(ins)
		collecttest.Relate(ins)
	}
	got := said(acp(t, `{}`))
	if len(got) != 1 || !strings.Contains(got[0], "0 IDE product folders") {
		t.Errorf("acp alone: %q", got)
	}
	// A second user of the host gets a note of their own.
	a := marker(t, support+"GoLand2025.1/options/llm.mcpServers.xml")
	b := marker(t, "/Users/other/Library/Application Support/JetBrains/GoLand2025.1/options/llm.mcpServers.xml")
	b.File.User = model.T("other")
	two := []collect.Input{a, b}
	collecttest.Relate(two)
	if got := said(all(t, two)); len(got) != 2 {
		t.Errorf("two users: %q", got)
	}
	// A file import dropped does not take the note with it.
	gone := input(t, "{}")
	gone.Text = nil
	two = []collect.Input{a, gone}
	collecttest.Relate(two)
	if got := said(collectOne(t, two[0])); len(got) != 1 {
		t.Errorf("beside a dropped file: %q", got)
	}
}

func TestWrongKindKeepsElement(t *testing.T) {
	r := acp(t, `{"agent_servers":{"a":7,"b":{"command":["x"],"env":["K"]},"c":{"command":"c","args":"--x","type":1},"d":{"command":"d","args":[["x"],"y",2]}}}`)
	want(t, "agents", agents(r), []string{"acp:a", "acp:b", "acp:c", "acp:d", "jetbrains-ai"})
	has(t, "notes", messages(r), "/agent_servers/a", "/agent_servers/b/command", "/agent_servers/b/env", "/agent_servers/c/args", "/agent_servers/c/type", "/agent_servers/d/args/0")
	has(t, "commands", strings.Join(modes(r, model.ModeACPCommand), "\n"), "c c --x", "d d y 2")
	r = acp(t, `{"agent_servers":[{"name":"l","command":"l"},5]}`)
	want(t, "list", agents(r), []string{"acp:1", "acp:l", "jetbrains-ai"})
	has(t, "said", messages(r), "MS-901")
	has(t, "not a map", messages(acp(t, `{"agent_servers":true}`)), "MS-901")
	has(t, "not an object", messages(acp(t, `[1]`)), "MS-901")
}

func TestSecretsAreNeverCopied(t *testing.T) {
	r := acp(t, `{"agent_servers":{"a":{"command":"a","args":["--api-key","`+placeholder()+`"],"env":{"TOKEN":"`+placeholder()+`"}}},
	"default_mcp_settings":{"api_key":"$K"},"other":{"deep":["`+placeholder()+`"]},"`+placeholder()+`":1}`)
	var got []string
	ptrs := map[string]bool{}
	for _, c := range kinds[*model.Credential](r) {
		got = append(got, string(c.Place)+" "+c.KeyName.Raw())
		p := c.Evidence[0].Pointer.Raw()
		if ptrs[p] {
			t.Errorf("%s recorded twice", p)
		}
		ptrs[p] = true
	}
	has(t, "creds", strings.Join(got, "\n"), "env-literal TOKEN", "config-literal --api-key", "env-reference api_key", "config-literal key in the top level")
	if strings.Contains(dump(t, r), secret()) {
		t.Error("secret")
	}
	has(t, "unknown", messages(r), "other")
}

func TestLimitsAreSaid(t *testing.T) {
	var tools, names []string
	for i := range 1003 {
		tools = append(tools, fmt.Sprintf(`"t%d"`, i))
	}
	r := mcp(t, `"use_idea_mcp":true,"idea_mcp_allowed_tools":[`+strings.Join(tools, ",")+`]`)
	has(t, "tools", messages(r), "MS-900", "3 pre-approved tools were not listed")
	if !slices.Contains(rules(r), "allow mcp__idea__*") || len(rules(r)) != 1001 {
		t.Errorf("%d rules", len(rules(r)))
	}
	for i := range 504 {
		names = append(names, fmt.Sprintf(`"a%d":{}`, i))
	}
	r = acp(t, `{"agent_servers":{`+strings.Join(names, ",")+`}}`)
	has(t, "agents", messages(r), "4 outside agents were not read")
}

func TestLongValuesAreNotCopied(t *testing.T) {
	long := strings.Repeat("v", 3000)
	r := acp(t, `{"default_mcp_settings":{"use_idea_mcp":true,"idea_mcp_allowed_tools":["`+long+`"]},"agent_servers":{"`+long+`":{"command":"`+long+`","args":["`+long+`"]}}}`)
	if strings.Contains(regexp.MustCompile(`"pointer":"[^"]*"`).ReplaceAllString(dump(t, r), ""), long) {
		t.Error("a long value was copied")
	}
}

func TestHugeListsAreNotQuadratic(t *testing.T) {
	rep := func(s string, n int) string { return strings.TrimSuffix(strings.Repeat(s+",", n), ",") }
	for _, body := range []string{
		`{"agent_servers":{` + rep(`"a":{"command":"c"}`, 30000) + `}}`,
		`{"default_mcp_settings":{"use_idea_mcp":true,"idea_mcp_allowed_tools":[` + rep(`"a"`, 150000) + `]}}`,
		`{` + rep(`"default_mcp_settings":{"use_idea_mcp":true,"idea_mcp_allowed_tools":["a"]}`, 20000) + `}`,
	} {
		start := time.Now()
		acp(t, body)
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("%.40s took %v", body, d)
		}
	}
}

func TestBadFileIsRefusedNotLost(t *testing.T) {
	for _, body := range []string{`{`, `{"x":"` + strings.Repeat("a", 2<<20) + `"}`} {
		r := acp(t, body)
		if kinds[*model.Source](r)[0].Parse != model.ParseRefused {
			t.Error("not refused")
		}
		want(t, "agent kept", agents(r), []string{"jetbrains-ai"})
	}
}

// A name from the file is never a tool name as written, and two names that
// clean to the same text stay two agents.
func TestOutsideAgentToolNamesAreClean(t *testing.T) {
	r := acp(t, `{"agent_servers":{"a b":{},"a_b":{},"a\nb":{},"<script>":{},"plain-name.v2":{}}}`)
	got := agents(r)
	if len(got) != 6 || !slices.Contains(got, "acp:a_b") || !slices.Contains(got, "acp:plain-name.v2") {
		t.Errorf("%q", got)
	}
}

// A folder above the IDE's may be called JetBrains too.
func TestProductFolderIsTheOneUnderTheIDEsDirectory(t *testing.T) {
	a := marker(t, "C:/Users/JetBrains/AppData/Roaming/JetBrains/Rider2025.1/options/llm.mcpServers.xml")
	b := marker(t, "C:/Users/JetBrains/AppData/Roaming/JetBrains/CLion2025.1/options/llm.mcpServers.xml")
	two := []collect.Input{a, b}
	collecttest.Relate(two)
	has(t, "count", messages(all(t, two)), "2 IDE product folders")
}
