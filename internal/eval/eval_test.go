package eval_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/eval"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/sim"
)

func common(id model.ID, kind model.Kind, path string) model.Common {
	return model.Common{ID: id, Kind: kind, Evidence: []model.Evidence{{Path: model.T(path)}}}
}

func finding(rule string, subject model.ID, sev model.Severity) model.Finding {
	return model.Finding{Common: common(model.ID("finding_"+rule+string(subject)), model.KindFinding, ""),
		Rule: rule, Subject: subject, Severity: sev}
}

// scene is a host and a repository, all of it reported correctly.
func scene() (sim.Truth, []eval.Observation) {
	at := func(tool, path string) sim.Locator {
		return sim.Locator{Tenant: "acme", Host: "alice-mbp", User: "alice", Tool: tool, Path: path}
	}
	truth := sim.Truth{
		Planted: []sim.Planted{
			{What: "trifecta-agent", Locator: at("claude-code", ".claude.json"), Expect: sim.Expect{
				Findings: []string{"MS-001", "MS-020"}, Verdict: "trifecta", Owner: "alice@example.com"}},
			{What: "look-alike", Locator: at("cursor", ".cursor/mcp.json"), Expect: sim.Expect{
				NoFindings: []string{"MS-021"}, Verdict: "none", Owner: "none"}},
			{What: "risky-workflow", Locator: sim.Locator{Tenant: "acme", Repo: "shop", Tool: "claude-code-action",
				Path: ".github/workflows/a.yml"}, Expect: sim.Expect{Findings: []string{"MS-070"}}},
		},
		CleanHosts: []string{},
	}
	code := &model.Agent{Common: common("agent_code", model.KindAgent, "/Users/alice/.claude.json"),
		Tool: "claude-code", Host: "host_a", OSUser: model.T("alice"), Owner: "owner_a", Verdict: model.VerdictTrifecta}
	cursor := &model.Agent{Common: common("agent_cursor", model.KindAgent, "/Users/alice/.cursor/mcp.json"),
		Tool: "cursor", Host: "host_a", OSUser: model.T("alice"), Verdict: model.VerdictNone}
	o := eval.Observation{Tenant: "acme",
		Records: []model.Record{
			&model.Host{Common: common("host_a", model.KindHost, ""), Hostname: model.T("alice-mbp")},
			code, cursor,
			&model.Owner{Common: common("owner_a", model.KindOwner, ""), Principal: model.T("alice@example.com")},
			&model.Context{Common: common("context_a", model.KindContext, ""), Agent: "agent_code"},
			&model.McpServer{Common: common("mcp_a", model.KindMcpServer, ""), UsedBy: []model.ID{"context_a"}},
		},
		Findings: []model.Finding{finding("MS-001", "context_a", model.Critical), finding("MS-020", "mcp_a", model.Medium)},
		Repos: []eval.Scan{{Repo: "shop",
			Records: []model.Record{&model.Agent{Common: common("agent_ci", model.KindAgent, ".github/workflows/a.yml"),
				Tool: "claude-code-action"}},
			Findings: []model.Finding{finding("MS-070", "agent_ci", model.High)},
		}},
		Repeat: &census.Diff{},
	}
	return truth, []eval.Observation{o}
}

func failures(t *testing.T, truth sim.Truth, obs []eval.Observation, want ...string) {
	t.Helper()
	got := eval.Score(truth, obs).Failures()
	for _, w := range want {
		if !slices.ContainsFunc(got, func(f string) bool { return strings.HasPrefix(f, w+":") }) {
			t.Errorf("no %q failure in %q", w, got)
		}
	}
	if len(want) == 0 && len(got) != 0 {
		t.Errorf("failures: %q", got)
	}
}

func TestACorrectCensusHasNoFailures(t *testing.T) {
	truth, obs := scene()
	failures(t, truth, obs)
	m := eval.Score(truth, obs)
	if m.Discovery != (eval.Ratio{Got: 3, Of: 3}) || m.Precision != (eval.Ratio{Got: 3, Of: 3}) ||
		m.Trifectas != (eval.Ratio{Got: 1, Of: 1}) || m.Findings != (eval.Ratio{Got: 3, Of: 3}) ||
		m.Owners != (eval.Ratio{Got: 2, Of: 2}) || m.Benign != (eval.Ratio{Got: 0, Of: 1}) {
		t.Errorf("%+v", m)
	}
}

func TestEveryMissIsAFailure(t *testing.T) {
	agent := func(o []eval.Observation, i int) *model.Agent { return o[0].Records[i].(*model.Agent) }
	cases := []struct {
		name   string
		change func(*sim.Truth, []eval.Observation)
		want   []string
	}{
		{"agent not found", func(_ *sim.Truth, o []eval.Observation) {
			o[0].Records = slices.Delete(o[0].Records, 2, 3)
		}, []string{"discovery"}},
		{"agent under another user", func(_ *sim.Truth, o []eval.Observation) {
			agent(o, 1).OSUser = model.T("bob")
		}, []string{"discovery", "precision"}},
		{"agent that is not there", func(_ *sim.Truth, o []eval.Observation) {
			o[0].Records = append(o[0].Records, &model.Agent{Common: common("agent_x", model.KindAgent, "x"),
				Tool: "codex", Host: "host_a", OSUser: model.T("alice")})
		}, []string{"precision"}},
		{"trifecta missed", func(_ *sim.Truth, o []eval.Observation) {
			agent(o, 1).Verdict = model.VerdictTwoLegs
		}, []string{"trifecta"}},
		{"finding missed", func(_ *sim.Truth, o []eval.Observation) {
			o[0].Findings = o[0].Findings[:1]
		}, []string{"finding"}},
		{"finding on the wrong agent", func(_ *sim.Truth, o []eval.Observation) {
			o[0].Findings[1].Subject = "agent_cursor"
		}, []string{"finding"}},
		{"false alarm on a look-alike", func(_ *sim.Truth, o []eval.Observation) {
			o[0].Findings = append(o[0].Findings, finding("MS-021", "agent_cursor", model.Low))
		}, []string{"forbidden"}},
		{"benign agent flagged", func(_ *sim.Truth, o []eval.Observation) {
			o[0].Findings = append(o[0].Findings, finding("MS-030", "agent_cursor", model.High))
		}, []string{"benign"}},
		{"benign agent called a trifecta", func(_ *sim.Truth, o []eval.Observation) {
			agent(o, 2).Verdict = model.VerdictTrifectaPossible
		}, []string{"benign"}},
		{"wrong owner", func(_ *sim.Truth, o []eval.Observation) {
			o[0].Records[3].(*model.Owner).Principal = model.T("bob@example.com")
		}, []string{"owner"}},
		{"shared account given an owner", func(_ *sim.Truth, o []eval.Observation) {
			agent(o, 2).Owner = "owner_a"
		}, []string{"shared"}},
		{"finding on a clean host", func(tr *sim.Truth, o []eval.Observation) {
			tr.CleanHosts = []string{"acme/alice-mbp"}
		}, []string{"clean"}},
		{"noise on identical input", func(_ *sim.Truth, o []eval.Observation) {
			o[0].Repeat = &census.Diff{Changed: []census.Change{{ID: "agent_code"}}}
		}, []string{"spurious"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			truth, obs := scene()
			c.change(&truth, obs)
			failures(t, truth, obs, c.want...)
		})
	}
}

func TestNoOwnerIsNoFalseAlarmForASharedAccount(t *testing.T) {
	truth, obs := scene()
	obs[0].Findings = append(obs[0].Findings, finding("MS-100", "agent_cursor", model.Medium))
	failures(t, truth, obs)

	truth.Planted[1].Expect.Owner = ""
	failures(t, truth, obs, "benign")
}

func TestOnlyListedWeeksAreScored(t *testing.T) {
	truth, obs := scene()
	later := obs[0]
	later.Week, later.Records, later.Findings, later.Repos = 1, nil, nil, nil
	failures(t, truth, append(obs, later))
}

func TestAWeekNeverObservedIsMissed(t *testing.T) {
	truth, _ := scene()
	failures(t, truth, nil, "discovery", "trifecta", "finding")
}

func TestPlantedChanges(t *testing.T) {
	truth, obs := scene()
	at := sim.Change{Tenant: "acme", Week: 1, Host: "alice-mbp", User: "alice", Tool: "claude-code"}
	change := func(kind, rule, host, tool string) sim.Change {
		c := at
		c.Kind, c.Rule, c.Host, c.Tool = kind, rule, host, tool
		return c
	}
	truth.Changes = []sim.Change{
		change("finding", "MS-111", "alice-mbp", "claude-code"),
		change("added", "", "alice-mbp", "cursor"),
		change("removed", "", "alice-mbp", "codex"),
		change("stale", "", "old-pc", ""),
	}
	week0 := obs[0]
	week0.Records = append(slices.Clone(week0.Records),
		&model.Host{Common: common("host_old", model.KindHost, ""), Hostname: model.T("old-pc")},
		&model.Agent{Common: common("agent_gone", model.KindAgent, "g"), Tool: "codex", Host: "host_a", OSUser: model.T("alice")})
	week1 := obs[0]
	week1.Week = 1
	f := finding("MS-111", "mcp_a", model.High)
	week1.Findings = append(slices.Clone(week1.Findings), f)
	week1.StaleHosts = []model.ID{"host_old"}
	week1.Diff = &census.Diff{
		Added:       []census.Ref{{ID: "agent_cursor", Kind: model.KindAgent}},
		Removed:     []census.Ref{{ID: "agent_gone", Kind: model.KindAgent}},
		FindingsNew: []census.Ref{{ID: f.ID, Kind: model.KindFinding}},
	}
	m := eval.Score(truth, []eval.Observation{week0, week1})
	if m.Changes != (eval.Ratio{Got: 4, Of: 4}) {
		t.Errorf("changes %+v: %q", m.Changes, m.Misses)
	}
	week1.Diff, week1.StaleHosts = &census.Diff{}, nil
	m = eval.Score(truth, []eval.Observation{week0, week1})
	if m.Changes != (eval.Ratio{Got: 0, Of: 4}) || !slices.ContainsFunc(m.Failures(), func(f string) bool { return strings.HasPrefix(f, "change:") }) {
		t.Errorf("changes %+v", m.Changes)
	}
}

func TestMetricsAdd(t *testing.T) {
	truth, obs := scene()
	obs[0].Findings = nil
	sum := eval.Score(truth, obs)
	sum.Add(eval.Score(truth, obs))
	if sum.Findings != (eval.Ratio{Got: 2, Of: 6}) || len(sum.Misses) == 0 {
		t.Errorf("%+v", sum)
	}
}

func TestLeaks(t *testing.T) {
	// Not periodic, so that only the right base64 offset matches.
	filler := sha256.Sum256(nil)
	secret := "ghp_" + hex.EncodeToString(filler[:18])
	for name, out := range map[string]string{
		"raw":     "x " + secret + " y",
		"inside":  secret[4:24],
		"base64":  base64.StdEncoding.EncodeToString([]byte(secret)),
		"shifted": base64.StdEncoding.EncodeToString([]byte("a" + secret)),
		"twice":   base64.URLEncoding.EncodeToString([]byte("ab" + secret + "z")),
		"hex":     hex.EncodeToString([]byte("a" + secret)),
		"HEX":     strings.ToUpper(hex.EncodeToString([]byte(secret))),
		"percent": "?q=%67%68%70%5F" + secret[4:16] + "&next=100%",
	} {
		got := eval.Leaks(map[string][]byte{"o": []byte(out)}, []string{secret})
		if len(got) != 1 {
			t.Errorf("%s: %d leaks", name, len(got))
		}
		for _, g := range got {
			if strings.Contains(g, secret[4:20]) || !strings.Contains(g, "o") {
				t.Errorf("%s: the report quotes the secret or names no output", name)
			}
		}
	}
	if got := eval.Leaks(map[string][]byte{"o": []byte("ghp_ and nothing else")}, []string{secret}); len(got) != 0 {
		t.Errorf("%q", got)
	}
}

func TestActive(t *testing.T) {
	hostile := []string{"<script>alert(1)</script>", "[a](javascript:alert(1))", `=HYPERLINK("x")`}
	bad := []struct{ name, data string }{
		{"o.txt", "a\x1b[2Jb"},
		{"o.md", "a\rb\x07"},
		{"o.html", "a‮b"},
		{"o.json", "{\"a\":\"\x1b\"}"},
		{"o.html", "<td>" + hostile[0] + "</td>"},
		{"o.md", "see " + hostile[1]},
		{"o.csv", "a,b\n1,\"" + strings.ReplaceAll(hostile[2], `"`, `""`) + "\"\n"},
		{"o.csv", "a,b\n1,@x\n"},
		{"o.csv", "a,b\n1,+x\n"},
		{"o.csv", "a,b\n1,\"unclosed\n"},
		{"o.md", "` " + hostile[1] + " and no closing backtick"},
		{"o.md", "`` a ` " + hostile[1]},
		{"o.md", "\\` " + hostile[1] + " `"},
		{"o.md", "```\n" + hostile[0] + "\n```\n" + hostile[0]},
		{"o.md", "```\nnever closed\n"},
		{"o.md", "````\n```\n````\nsee " + hostile[0]},
		{"o.html", "`" + hostile[0] + "`"},
	}
	for _, c := range bad {
		if len(eval.Active(c.name, []byte(c.data), hostile)) == 0 {
			t.Errorf("%s: %q passed", c.name, c.data)
		}
	}
	good := []struct{ name, data string }{
		{"o.html", "<td>&lt;script&gt;alert(1)&lt;/script&gt;</td>\n\t<p>=HYPERLINK</p>"},
		{"o.md", "\\[a\\](javascript:alert(1))"},
		{"o.md", "- on ` " + hostile[0] + " ` runs"},
		{"o.md", "`` a ` " + hostile[1] + " `` b"},
		{"o.md", "text\n\n```\n" + hostile[0] + "\n``\n" + hostile[1] + "\n```\n"},
		{"o.csv", "a,b\n-1,'=HYPERLINK(1)\n"},
		{"o.json", `{"a":"<script>alert(1)</script>"}`},
	}
	for _, c := range good {
		if got := eval.Active(c.name, []byte(c.data), hostile); len(got) != 0 {
			t.Errorf("%s: %q: %q", c.name, c.data, got)
		}
	}
}

func TestAGapIsExcusedOnlyInABundleAsAWholeValue(t *testing.T) {
	half, other := strings.Repeat("abcd", 5), strings.Repeat("wxyz", 5)
	secrets, gaps := []string{half + other}, []string{half, other}
	bundle := []byte(`{"a": "` + half + `", "b": "` + other + `"}`)
	whole := []byte(`{"a": "` + half + other + `"}`)
	for _, x := range []struct {
		name         string
		data         []byte
		leak, gapped bool
	}{
		{"h.muster.tgz", bundle, false, false},
		{"h.muster.tgz", whole, true, false},
		{"report.md", bundle, true, true},
		{"report.md", []byte("x " + half), true, true},
	} {
		rest, outside := eval.Excuse(map[string][]byte{x.name: x.data}, gaps)
		if got := len(eval.Leaks(rest, secrets)) > 0; got != x.leak {
			t.Errorf("%s %s: leak %v", x.name, x.data, got)
		}
		if got := len(outside) > 0; got != x.gapped {
			t.Errorf("%s %s: gap outside %v", x.name, x.data, outside)
		}
	}
}
