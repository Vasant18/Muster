package export_test

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/export"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/testkit/reportworld"
)

var update = flag.Bool("update", false, "rewrite the golden files under testdata")

func plans(t *testing.T) map[string][]byte {
	t.Helper()
	plain, _ := reportworld.SmallOffice(reportworld.Plain)
	hostile, _ := reportworld.SmallOffice(reportworld.Hostile())
	return map[string][]byte{
		"small-office/agentshield-plan.sh": export.Plan(plain, nil),
		"hostile/agentshield-plan.sh":      export.Plan(hostile, nil),
	}
}

func TestGoldenPlan(t *testing.T) {
	for name, got := range plans(t) {
		path := filepath.Join("testdata", "golden", name)
		if *update {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, got, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run with -update)", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from %s (run with -update and review the diff)", name, path)
		}
	}
}

var (
	safeWord = regexp.MustCompile(`^[A-Za-z0-9._@:/=-]{1,256}$`)
	veilName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	flags    = []string{"-owner", "-role", "-attr", "-key"}
	fixed    = []string{"set -eu", export.Guard}
)

// commands joins continued lines and drops comments and blank lines.
func commands(t *testing.T, plan string) []string {
	t.Helper()
	if !strings.HasSuffix(plan, "\n") {
		t.Fatal("plan does not end in a newline")
	}
	var out []string
	cur := ""
	for _, line := range strings.Split(strings.TrimSuffix(plan, "\n"), "\n") {
		if cur == "" && (line == "" || strings.HasPrefix(line, "#")) {
			continue
		}
		if c, ok := strings.CutSuffix(line, " \\"); ok {
			if cur != "" {
				c = strings.TrimPrefix(c, "  ")
			}
			cur += c + " "
			continue
		}
		if cur != "" {
			line = strings.TrimPrefix(line, "  ")
		}
		out = append(out, cur+line)
		cur = ""
	}
	if cur != "" {
		t.Fatal("plan ends in a continued line")
	}
	return out
}

// checkPlan is the pure-Go form of `sh -n` plus the safe set: every line is
// a comment, blank, one of the fixed lines, or `veilctl agent add` with
// words from the safe set. No quote, expansion, operator or redirect can
// appear outside the fixed lines, so the shell has nothing to interpret.
func checkPlan(t *testing.T, name, plan string) []string {
	t.Helper()
	for i, c := range []byte(plan) {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			t.Fatalf("%s: byte %#x at %d; the plan must be printable ASCII", name, c, i)
		}
	}
	lines := strings.Split(plan, "\n")
	if lines[0] != "#!/bin/sh" {
		t.Errorf("%s: first line %q", name, lines[0])
	}
	cmds := commands(t, plan)
	if len(cmds) < 2 || cmds[0] != fixed[0] || cmds[1] != fixed[1] {
		t.Fatalf("%s: the review guard must be the first command after set -eu", name)
	}
	var names []string
	for _, c := range cmds[2:] {
		if slices.Contains(fixed, c) {
			continue
		}
		words := strings.Split(c, " ")
		if len(words) < 4 || strings.Join(words[:3], " ") != "veilctl agent add" {
			t.Errorf("%s: unexpected command %q", name, c)
			continue
		}
		if !veilName.MatchString(words[3]) || words[3] == "unknown" {
			t.Errorf("%s: agent name %q outside VEIL's names", name, words[3])
		}
		names = append(names, words[3])
		for i := 3; i < len(words); i++ {
			wd := words[i]
			if slices.Contains(flags, wd) {
				if i+1 >= len(words) {
					t.Errorf("%s: flag %s without a value", name, wd)
				}
				continue
			}
			if !safeWord.MatchString(wd) || strings.HasPrefix(wd, "-") {
				t.Errorf("%s: unsafe word %q in %q", name, wd, c)
			}
		}
		for _, f := range []string{"-attr muster_id=agt_", "-attr source=muster", "-key ./keys/" + words[3] + ".pub", "-owner "} {
			if !strings.Contains(c, f) {
				t.Errorf("%s: %q lacks %q", name, c, f)
			}
		}
		owner := words[slices.Index(words, "-owner")+1]
		if !veilName.MatchString(owner) {
			t.Errorf("%s: owner %q outside VEIL's names", name, owner)
		}
	}
	if s := slices.Clone(names); len(slices.Compact(slices.Sorted(slices.Values(s)))) != len(names) {
		t.Errorf("%s: an agent name is used twice: %v", name, names)
	}
	return names
}

func TestPlanNoUnsafeWord(t *testing.T) {
	for name, p := range plans(t) {
		checkPlan(t, name, string(p))
	}
}

func TestPlanSmallOffice(t *testing.T) {
	plain, _ := reportworld.SmallOffice(reportworld.Plain)
	p := string(export.Plan(plain, nil))
	got := checkPlan(t, "small-office", p)
	// score order; gemini-cli has no owner and is a comment only
	want := []string{"alice-claude-code", "bob-codex", "carol-claude-code-action", "carol-openclaw", "alice-cursor", "bob-claude-desktop"}
	if !slices.Equal(got, want) {
		t.Errorf("agents %v, want %v", got, want)
	}
	for _, s := range []string{
		"veilctl agent add alice-claude-code -owner alice -role developer-assistant \\\n  -attr muster_id=agt_",
		"# suggested role: developer-assistant (from capabilities: read-private-data, ingest-untrusted, communicate-out, execute-code)",
		"# evidence: ~/.claude/settings.json:3; MS-001 critical",
		"# mode permission_mode: bypassPermissions",
		"# skipped: no owner was found",
		"# No registry export was compared, so every agent is listed.",
	} {
		if !strings.Contains(p, s) {
			t.Errorf("plan lacks %q", s)
		}
	}
}

func TestPlanRegistry(t *testing.T) {
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	s.Registry = &report.Registry{Tenant: "acme"}
	for i, r := range s.Records {
		if a, ok := r.(*model.Agent); ok {
			c := *a
			c.Registry = model.RegistryKnown
			if c.Tool == "codex" {
				c.Registry = model.RegistryUnknown
			}
			s.Records[i] = &c
		}
	}
	got := checkPlan(t, "registry", string(export.Plan(s, nil)))
	if !slices.Equal(got, []string{"bob-codex"}) {
		t.Errorf("with a registry, only unknown agents: got %v", got)
	}
}

// TestPlanHostileOnlyInComments: every payload in the hostile office stays
// in comments, and the agents whose names carry one are comments only.
func TestPlanHostileOnlyInComments(t *testing.T) {
	hostile, _ := reportworld.SmallOffice(reportworld.Hostile())
	p := string(export.Plan(hostile, nil))
	names := checkPlan(t, "hostile", p)
	if slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "alice-") }) {
		t.Error("an agent whose owner carries a payload was planned")
	}
	if !slices.Equal(names, []string{"bob-codex", "bob-claude-desktop"}) {
		t.Errorf("want only the agents with clean owner and tool planned, got %v", names)
	}
	if strings.Count(p, "# skipped: name has characters outside the safe set") != 4 {
		t.Errorf("want the hostile agents listed as comments only:\n%s", p)
	}
	for _, c := range commands(t, p) {
		for _, m := range []string{"evil", "$(", "`", ";", "|", "&", ">", "<", "\"", "'", "rm "} {
			if c != export.Guard && strings.Contains(c, m) {
				t.Errorf("payload %q in a command: %q", m, c)
			}
		}
	}
}

func TestPlanNoAgents(t *testing.T) {
	s := report.Snapshot{Tenant: "acme", TakenAt: reportworld.TakenAt}
	p := string(export.Plan(s, nil))
	checkPlan(t, "empty", p)
	if !strings.Contains(p, "# No agent to register.") {
		t.Error("an empty plan says so")
	}
}

// TestPlanNamesVEILAccepts: words the shell would take but VEIL would not
// (":" and "/" in a name or owner) make the agent a comment only, and two
// agents that would share a name get distinct ones.
func TestPlanNamesVEILAccepts(t *testing.T) {
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	var extra []model.Record
	for i, r := range s.Records {
		switch x := r.(type) {
		case *model.Agent:
			c := *x
			switch c.Tool {
			case "cursor":
				c.Tool = "cur:sor"
			case "codex":
				twin := c
				twin.ID = model.AgentID("acme", "hst_000000000001", "codex", "bob", "user")
				extra = append(extra, &twin)
			}
			s.Records[i] = &c
		case *model.Owner:
			if x.Principal.Equal(model.T("carol@example.com")) {
				c := *x
				c.Principal = model.T("ops/carol@example.com")
				s.Records[i] = &c
			}
		}
	}
	s.Records = append(s.Records, extra...)
	got := checkPlan(t, "names", string(export.Plan(s, nil)))
	want := []string{"alice-claude-code", "bob-codex", "bob-codex-" + strings.TrimPrefix(string(extra[0].RecordID()), "agt_")[:6], "bob-claude-desktop"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestPlanOwnerWithoutLocalPart: "@example.com" passes the shell's safe set
// but leaves no owner name; a name starting with "-" would read as a flag.
func TestPlanOwnerWithoutLocalPart(t *testing.T) {
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	for i, r := range s.Records {
		if o, ok := r.(*model.Owner); ok && o.Principal.Equal(model.T("alice@example.com")) {
			c := *o
			c.Principal = model.T("@example.com")
			s.Records[i] = &c
		}
	}
	for _, n := range checkPlan(t, "no local part", string(export.Plan(s, nil))) {
		if strings.HasPrefix(n, "-") || strings.Contains(n, "claude-code") && !strings.HasPrefix(n, "carol") {
			t.Errorf("planned %q for an owner with no local part", n)
		}
	}
}

// TestPlanHasOneTenant: another tenant's agents are left out of the plan and
// the plan says so.
func TestPlanHasOneTenant(t *testing.T) {
	a, _ := reportworld.SmallOffice(reportworld.Plain)
	other := reportworld.Plain
	other.AliceMail, other.CarolMail = "zed@beta.example", "yan@beta.example"
	b, _ := reportworld.SmallOfficeIn("beta", other)
	a.Records = append(a.Records, b.Records...)
	a.Findings = append(a.Findings, b.Findings...)
	a.Scores = append(a.Scores, b.Scores...)
	p := string(export.Plan(a, nil))
	checkPlan(t, "one tenant", p)
	for _, r := range b.Records {
		if strings.Contains(p, string(r.RecordID())) {
			t.Fatalf("plan holds the other tenant's %s", r.RecordID())
		}
	}
	for _, w := range []string{"zed", "yan@", "beta.example"} {
		if strings.Contains(p, w) {
			t.Errorf("plan holds the other tenant's %q", w)
		}
	}
	if !strings.Contains(p, "records of another tenant were left out") {
		t.Error("plan does not say it left records out")
	}
}

// TestPlanCommentsCannotBreakOut: a line break or control character in any
// text a comment carries (name, tool, owner, evidence path, mode) must not
// start a line that the shell would run.
func TestPlanCommentsCannotBreakOut(t *testing.T) {
	const evil = "x\nrm -rf /\r\nrm -rf ~\n\x1b[2J"
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	s.Records = slices.Clone(s.Records)
	for i, r := range s.Records {
		switch x := r.(type) {
		case *model.Agent:
			c := *x
			c.Name = model.T(evil)
			c.Modes = map[string]model.Text{"permission_mode": model.T(evil)}
			if c.Tool == "cursor" {
				c.Tool = evil
			}
			s.Records[i] = &c
		case *model.Owner:
			if x.Principal.Equal(model.T("bob@example.com")) {
				c := *x
				c.Principal = model.T(evil + "@example.com")
				s.Records[i] = &c
			}
		}
	}
	s.Findings = slices.Clone(s.Findings)
	for i := range s.Findings {
		s.Findings[i].Evidence = []model.Evidence{{Source: s.Findings[i].Evidence[0].Source, Path: model.T(evil), Line: 2}}
	}
	p := string(export.Plan(s, nil))
	checkPlan(t, "break out", p)
	for _, line := range strings.Split(p, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "rm ") || strings.Contains(line, "\x1b") {
			t.Errorf("a payload became its own line: %q", line)
		}
	}
}
