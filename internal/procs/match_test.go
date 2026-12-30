package procs

import (
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

func programs(t testing.TB) []catalog.AgentProcess {
	t.Helper()
	c, err := catalog.Builtin()
	if err != nil || len(c.AgentProcesses) == 0 {
		t.Fatalf("catalogue: %v", err)
	}
	return c.AgentProcesses
}

func facts(t testing.TB, os string, agents []Agent, servers ...Server) Facts {
	return Facts{OS: os, Agents: agents, Servers: servers, Programs: programs(t)}
}

func run(t testing.TB, f Facts, list string) Marks { return Match(Parse([]byte(list)), f) }

var (
	aliceClaude = Agent{ID: "agt_a", Tool: "claude-code", User: "alice"}
	bobClaude   = Agent{ID: "agt_b", Tool: "claude-code", User: "bob"}
	aliceDesk   = Agent{ID: "agt_d", Tool: "claude-desktop", User: "alice"}
	aliceCodex  = Agent{ID: "agt_x", Tool: "codex", User: "alice"}
)

func lines(m Marks, a Agent) []int { return m.Lines[a.ID] }

func TestAProgramWithItsPathMarksTheAgent(t *testing.T) {
	f := facts(t, "linux", []Agent{aliceClaude, bobClaude, aliceCodex})
	m := run(t, f, "1 alice /home/alice/.local/bin/claude --resume\n2 alice /usr/bin/ls\n")
	if got := lines(m, aliceClaude); len(got) != 1 || got[0] != 1 {
		t.Fatalf("%+v", m)
	}
	if len(m.Lines) != 1 {
		t.Fatalf("others were marked: %+v", m)
	}
}

func TestWhatDoesNotMarkAnAgent(t *testing.T) {
	f := facts(t, "linux", []Agent{aliceClaude, aliceDesk})
	for name, list := range map[string]string{
		"the name without a path":         "1 alice claude\n",
		"a relative path":                 "1 alice ./claude\n",
		"a dotted relative path":          "1 alice bin/claude\n",
		"another account":                 "1 bob /usr/local/bin/claude\n",
		"a root process":                  "1 root /usr/local/bin/claude\n",
		"an account that extends it":      "1 alice2 /usr/local/bin/claude\n",
		"no account":                      `{"pid":1,"exe":"/usr/local/bin/claude"}` + "\n",
		"a longer name":                   "1 alice /usr/local/bin/claude-code\n",
		"a name that ends the same":       "1 alice /usr/local/bin/notclaude\n",
		"a script of that name":           "1 alice /usr/local/bin/claude.sh\n",
		"another case":                    "1 alice /usr/local/bin/Claude\n",
		"the name inside the path":        "1 alice /home/claude/bin/run\n",
		"the name as an argument":         "1 alice /bin/sh -c claude\n",
		"a directory of that name":        "1 alice /usr/local/bin/claude/run\n",
		"the app name without its folder": "1 alice /tmp/Claude\n",
		"an interpreter flag first":       "1 alice node --require /opt/claude /opt/app.js\n",
		"an interpreter alone":            "1 alice /usr/bin/node\n",
		"a script of the wrong package":   "1 alice node /srv/node_modules/other/cli.js\n",
		"a Windows path on a Unix host":   "1 alice C:\\bin\\claude.exe\n",
	} {
		if m := run(t, f, list); len(m.Lines) != 0 {
			t.Errorf("%s: %+v", name, m)
		}
	}
}

func TestPathsThatMarkAnAgent(t *testing.T) {
	f := facts(t, "linux", []Agent{aliceClaude, aliceDesk})
	for name, c := range map[string]struct {
		list  string
		agent Agent
	}{
		"a node script in the package": {"1 alice node /home/alice/.nvm/lib/node_modules/@anthropic-ai/claude-code/cli.js\n", aliceClaude},
		"a node script by its path":    {"1 alice /usr/bin/node /opt/bin/claude\n", aliceClaude},
		"a desktop app":                {"1 alice /Applications/Claude.app/Contents/MacOS/Claude\n", aliceDesk},
		"the JSON exe over argv 0":     {`{"pid":1,"user":"alice","exe":"/opt/x/claude","args":["claude","-p"]}` + "\n", aliceClaude},
	} {
		if m := run(t, f, c.list); len(lines(m, c.agent)) != 1 {
			t.Errorf("%s: %+v", name, m)
		}
	}
}

func TestNoPathIsCounted(t *testing.T) {
	f := facts(t, "linux", []Agent{aliceClaude})
	m := run(t, f, "1 alice claude\n2 alice ./claude\n3 alice /usr/bin/ls\n")
	if m.Counts.NoPath != 2 || len(m.Lines) != 0 {
		t.Fatalf("%+v", m)
	}
}

func TestWindowsAccounts(t *testing.T) {
	list := `{"pid":9,"user":"CORP\\Alice","exe":"C:\\Users\\alice\\.local\\bin\\claude.exe","args":["claude"]}` + "\n"
	if m := run(t, facts(t, "windows", []Agent{aliceClaude}), list); len(lines(m, aliceClaude)) != 1 {
		t.Errorf("domain and case on Windows: %+v", m)
	}
	if m := run(t, facts(t, "linux", []Agent{aliceClaude}), list); len(m.Lines) != 0 {
		t.Errorf("a Windows name on Linux: %+v", m)
	}
	other := `{"pid":9,"user":"CORP\\bob","exe":"C:\\Users\\alice\\.local\\bin\\claude.exe"}` + "\n"
	if m := run(t, facts(t, "windows", []Agent{aliceClaude}), other); len(m.Lines) != 0 {
		t.Errorf("another Windows account: %+v", m)
	}
	app := `{"pid":9,"user":"alice","exe":"C:\\Users\\alice\\AppData\\Local\\AnthropicClaude\\Claude.exe"}` + "\n"
	if m := run(t, facts(t, "windows", []Agent{aliceDesk}), app); len(lines(m, aliceDesk)) != 1 {
		t.Errorf("the desktop app on Windows: %+v", m)
	}
}

func TestEvidenceIsBounded(t *testing.T) {
	var b strings.Builder
	for i := range 40 {
		b.WriteString(rec(i+1, "alice", "/opt/bin/claude") + "\n")
	}
	m := run(t, facts(t, "linux", []Agent{aliceClaude}), b.String())
	got := lines(m, aliceClaude)
	if len(got) != MaxEvidence || got[0] != 1 || got[MaxEvidence-1] != MaxEvidence {
		t.Fatalf("%v", got)
	}
}

func server(cmd string, args []string, agents ...model.ID) Server {
	return Server{Command: cmd, Args: args, Agents: agents}
}

func TestAServerCommandMarksTheAgentThatUsesIt(t *testing.T) {
	pkg := []string{"-y", "@scope/server"}
	f := facts(t, "linux", []Agent{aliceClaude, bobClaude}, server("npx", pkg, aliceClaude.ID))
	for name, list := range map[string]string{
		"the same words":          "5 alice npx -y @scope/server\n",
		"the command with a path": "5 alice /usr/bin/npx -y @scope/server\n",
	} {
		if m := run(t, f, list); len(lines(m, aliceClaude)) != 1 {
			t.Errorf("%s: %+v", name, m)
		}
	}
	for name, list := range map[string]string{
		"an extra argument":   "5 alice npx -y @scope/server --more\n",
		"a missing argument":  "5 alice npx -y\n",
		"another order":       "5 alice npx @scope/server -y\n",
		"another package":     "5 alice npx -y @scope/other\n",
		"another command":     "5 alice pnpx -y @scope/server\n",
		"another account":     "5 bob npx -y @scope/server\n",
		"a prefix of an arg":  "5 alice npx -y @scope/server2\n",
		"only the arguments":  "5 alice -y @scope/server\n",
		"the words in a path": "5 alice /x/npx -y @scope/server/\n",
	} {
		if m := run(t, f, list); len(m.Lines) != 0 {
			t.Errorf("%s: %+v", name, m)
		}
	}
}

func TestAServerWithoutArgumentsNeedsItsWholePath(t *testing.T) {
	bare := facts(t, "linux", []Agent{aliceClaude}, server("serve", nil, aliceClaude.ID))
	if m := run(t, bare, "5 alice serve\n6 alice /usr/bin/serve\n"); len(m.Lines) != 0 {
		t.Errorf("a bare command: %+v", m)
	}
	full := facts(t, "linux", []Agent{aliceClaude}, server("/opt/mcp/serve", nil, aliceClaude.ID))
	if m := run(t, full, "5 alice /opt/mcp/serve\n"); len(lines(m, aliceClaude)) != 1 {
		t.Errorf("the whole path: %+v", m)
	}
	if m := run(t, full, "5 alice /other/serve\n6 alice serve\n"); len(m.Lines) != 0 {
		t.Errorf("another path: %+v", m)
	}
}

func TestAServerOfManyAgentsMarksNone(t *testing.T) {
	two := Agent{ID: "agt_c", Tool: "cursor", User: "alice"}
	args := []string{"srv.js"}
	f := facts(t, "linux", []Agent{aliceClaude, two, bobClaude}, server("node", args, aliceClaude.ID, two.ID, bobClaude.ID))
	m := run(t, f, "5 alice node srv.js\n")
	if len(m.Lines) != 0 || m.Counts.Ambiguous != 1 {
		t.Errorf("two agents of one account: %+v", m)
	}
	// the other account's agent is not a candidate for this process
	m = run(t, f, "5 bob node srv.js\n")
	if len(lines(m, bobClaude)) != 1 || len(m.Lines) != 1 {
		t.Errorf("one agent of that account: %+v", m)
	}
	// one agent with two contexts is one agent
	f = facts(t, "linux", []Agent{aliceClaude}, server("node", args, aliceClaude.ID, aliceClaude.ID))
	if m = run(t, f, "5 alice node srv.js\n"); len(lines(m, aliceClaude)) != 1 {
		t.Errorf("two contexts of one agent: %+v", m)
	}
}

func TestAnAgentOfAnotherHostIsNotKnown(t *testing.T) {
	f := facts(t, "linux", []Agent{aliceClaude}, server("node", []string{"a.js"}, "agt_elsewhere"))
	if m := run(t, f, "5 alice node a.js\n"); len(m.Lines) != 0 || m.Counts.Ambiguous != 0 {
		t.Errorf("%+v", m)
	}
}

func TestAbsenceIsNeverRecorded(t *testing.T) {
	f := facts(t, "linux", []Agent{aliceClaude, aliceCodex}, server("node", []string{"a.js"}, aliceClaude.ID))
	for _, list := range []string{"", "\n\n", "1 alice /bin/ls\n", strings.Repeat("x\n", 50)} {
		m := Match(Parse([]byte(list)), f)
		if len(m.Lines) != 0 {
			t.Errorf("%q marked %+v", list, m)
		}
	}
	if _, has := Match(List{}, f).Lines[aliceClaude.ID]; has {
		t.Error("an agent has an entry although nothing shows it running")
	}
}

func TestMatchIsTheSameForAnyOrderOfTheList(t *testing.T) {
	f := facts(t, "linux", []Agent{aliceClaude, aliceCodex})
	a := "1 alice /bin/codex\n2 alice /opt/claude\n3 alice /bin/ls\n"
	b := "3 alice /bin/ls\n2 alice /opt/claude\n1 alice /bin/codex\n"
	ma, mb := run(t, f, a), run(t, f, b)
	if len(ma.Lines) != 2 || len(mb.Lines) != 2 {
		t.Fatalf("%+v %+v", ma, mb)
	}
}

func FuzzMatch(f *testing.F) {
	f.Add([]byte("1 alice /opt/bin/claude\n2 alice npx -y @scope/server\n"))
	f.Add([]byte(`{"pid":3,"user":"CORP\\alice","exe":"C:\\x\\claude.exe","cmdline":"a \"b\""}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		fa := facts(t, "windows", []Agent{aliceClaude, aliceDesk}, server("npx", []string{"-y", "p"}, aliceClaude.ID))
		m := Match(Parse(data), fa)
		for id, ls := range m.Lines {
			if len(ls) == 0 || len(ls) > MaxEvidence || (id != aliceClaude.ID && id != aliceDesk.ID) {
				t.Fatalf("%v %v", id, ls)
			}
		}
	})
}
