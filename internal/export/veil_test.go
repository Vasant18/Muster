package export_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/export"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
)

func seed(t *testing.T, s report.Snapshot) (*dpFile, *azFile, export.Seed) {
	t.Helper()
	out := export.VeilSeed(s, nil)
	return checkPolicy(t, out.Policy), checkAuthz(t, out.Authz), out
}

func hostileCensus() report.Snapshot {
	srvs := officeServers()
	for i, n := range hostileNames {
		srvs = append(srvs, srv{name: n, pkg: fmt.Sprintf("x@%d", i), pin: model.PinExact, classes: []model.Class{ing}, by: []string{"claude-code"}})
	}
	return veilCensus("acme", srvs...)
}

func TestGoldenVeilSeed(t *testing.T) {
	for name, s := range map[string]report.Snapshot{
		"veil/plain":   veilCensus("acme", officeServers()...),
		"veil/hostile": hostileCensus(),
	} {
		out := export.VeilSeed(s, nil)
		for file, got := range map[string][]byte{export.VeilPolicyFile: out.Policy, export.VeilAuthzFile: out.Authz} {
			path := filepath.Join("testdata", "golden", name, file)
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
				t.Fatalf("%s: %v (run with -update)", path, err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s differs from %s (run with -update and review the diff)", file, path)
			}
		}
	}
}

// TestVeilSeedAskDenyMapping: what the census says about a server becomes
// the data plane's decision and AgentShield's, call by call.
func TestVeilSeedAskDenyMapping(t *testing.T) {
	dp, az, _ := seed(t, veilCensus("acme", officeServers()...))
	type call struct{ server, tool string }
	type dpWant struct {
		denied, noted bool
		allowedBy     string
	}
	for c, w := range map[call]dpWant{
		{"filesystem", "read_file"}:     {allowedBy: "allow"},
		{"filesystem", "get_secret"}:    {denied: true},
		{"gmail", "list_messages"}:      {allowedBy: "allow"},
		{"gmail", "send_email"}:         {allowedBy: "allow", noted: true},
		{"gmail", "get_password"}:       {denied: true},
		{"shell", "run_command"}:        {denied: true},
		{"shell", "list_processes"}:     {allowedBy: "allow", noted: true},
		{"crm", "query"}:                {allowedBy: "allow", noted: true},
		{"memory", "create_entities"}:   {allowedBy: "allow", noted: true},
		{"memory", "read_graph"}:        {allowedBy: "allow"},
		{"docs", "search"}:              {allowedBy: "allow"},
		{"unseen", "anything"}:          {denied: true},
		{"GMAIL", "send_email"}:         {denied: true},
		{"gmail ", "list_messages"}:     {denied: true},
		{"filesystem2", "read_file"}:    {denied: true},
		{"", "read_file"}:               {denied: true},
		{"shell", "get_private_key"}:    {denied: true},
		{"filesystem", "write_file"}:    {allowedBy: "allow"},
		{"docs", "run_script_anything"}: {allowedBy: "allow"},
	} {
		d := dp.decide(c.server, c.tool)
		if (d.Denied != "") != w.denied || (len(d.Noted) > 0) != w.noted || !strings.HasPrefix(d.Allowed, w.allowedBy) || w.allowedBy == "" && d.Allowed != "" {
			t.Errorf("data plane %v: got %+v, want %+v", c, d, w)
		}
	}
	roles := map[string][]string{"claude-code": {"data-operator"}, "codex": {"developer-assistant"}, "cursor": {"assistant"}}
	for who, cases := range map[string]map[call]string{
		"claude-code": {
			{"filesystem", "read_file"}: "allow", {"gmail", "send_email"}: "ask", {"gmail", "list_messages"}: "allow",
			{"gmail", "get_credentials"}: "deny", {"docs", "search"}: "allow", {"shell", "list_processes"}: "deny", {"crm", "query"}: "deny",
		},
		"codex": {
			{"shell", "run_command"}: "deny", {"shell", "list_processes"}: "ask", {"gmail", "send_email"}: "ask",
			{"gmail", "list_messages"}: "allow", {"filesystem", "read_file"}: "deny",
		},
		"cursor": {
			{"crm", "query"}: "ask", {"memory", "create_entities"}: "ask", {"memory", "read_graph"}: "allow", {"gmail", "list_messages"}: "deny",
		},
	} {
		for c, want := range cases {
			if got := az.decide(roles[who], c.server, c.tool); got != want {
				t.Errorf("AgentShield %s %v: got %s, want %s", who, c, got, want)
			}
		}
	}
}

func TestVeilSeedRoleNamesMatchPlan(t *testing.T) {
	_, az, _ := seed(t, veilCensus("acme", officeServers()...))
	got := map[string]bool{}
	for _, r := range az.Roles {
		got[r.Name] = true
	}
	for _, want := range []string{"assistant", "data-operator", "developer-assistant"} {
		if !got[want] {
			t.Errorf("no role %s in %v", want, got)
		}
	}
}

// TestVeilSeedHostileNamesAreData: a server name is a string the policy
// compares with, never part of the policy. Each name leaves every other
// decision as it was, and is allowed only as itself.
func TestVeilSeedHostileNamesAreData(t *testing.T) {
	base, _, _ := seed(t, veilCensus("acme", officeServers()...))
	hdp, haz, out := seed(t, hostileCensus())
	probes := []string{"zzz", "x", "true", "false", "", "gmail", "shell", "crm", "filesystem", "docs", "memory", "unseen", " ", "a", "b"}
	for _, n := range hostileNames {
		probes = append(probes, n, n+"x", "x"+n, strings.TrimSpace(n))
	}
	tools := []string{"read", "send_email", "run_command", "get_secret", "x", ""}
	for _, srvName := range probes {
		for _, tool := range tools {
			d, b := hdp.decide(srvName, tool), base.decide(srvName, tool)
			if slices.Contains(hostileNames, srvName) {
				if d.Allowed == "" && d.Denied != "" && tool != "get_secret" {
					t.Errorf("%q.%q is not allowed as itself: %+v", srvName, tool, d)
				}
				continue
			}
			if (d.Denied != "") != (b.Denied != "") || (d.Allowed != "") != (b.Allowed != "") || len(d.Noted) != len(b.Noted) {
				t.Errorf("a hostile name changed the decision for %q.%q: %+v, was %+v", srvName, tool, d, b)
			}
		}
	}
	for _, n := range hostileNames {
		var own []celNode
		for _, r := range hdp.MCP.Rules {
			if r.Action == "allow" {
				if eq, ok := r.cond.(celEq); ok && eq.lit == n {
					own = append(own, eq)
				}
			}
		}
		if len(own) != 1 {
			t.Errorf("%q: want one allow rule that is exactly server == the name, got %d", n, len(own))
		}
	}
	// none of these names is a VEIL permission, so AgentShield never names them
	text := string(out.Authz)
	for _, n := range hostileNames {
		if strings.Contains(text, n) {
			t.Errorf("AgentShield file holds %q", n)
		}
	}
	for _, r := range haz.Roles {
		for _, p := range slices.Concat(r.Allow, r.Ask) {
			if !slices.Contains([]string{"filesystem:*", "gmail:*", "docs:*", "memory:*", "crm:*", "shell:*"}, p) {
				t.Errorf("role %s: permission %q", r.Name, p)
			}
		}
	}
}

// TestVeilSeedNothingUnescaped: no payload appears raw, and no line is
// anything but a comment, a table, or a key with a quoted value.
func TestVeilSeedNothingUnescaped(t *testing.T) {
	_, _, out := seed(t, hostileCensus())
	for _, raw := range []string{"\u202E", "\u2800", "\U0001D159", "\r", "\u0430", "x\" ||", "\x1b"} {
		if strings.Contains(string(out.Policy), raw) && !commentOnly(string(out.Policy), raw) {
			t.Errorf("policy holds %q outside a comment", raw)
		}
		if strings.Contains(string(out.Authz), raw) {
			t.Errorf("AgentShield file holds %q", raw)
		}
	}
	for _, line := range strings.Split(string(out.Policy), "\n") {
		switch {
		case line == "", strings.HasPrefix(line, "#"), line == "[mcp]", line == "[[mcp.rules]]", line == `mode = "monitor"`, line == `default = "deny"`:
		case strings.HasPrefix(line, `name = "`), strings.HasPrefix(line, `when = "`), strings.HasPrefix(line, `action = "`):
		default:
			t.Errorf("unexpected line %q", line)
		}
	}
}

// commentOnly reports whether every line holding s is a comment.
func commentOnly(text, s string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, s) && !strings.HasPrefix(l, "#") {
			return false
		}
	}
	return true
}

// TestVeilSeedNoEvidence: only server names and the catalogue's own words
// reach the files; paths, explanations, packages, commands, hosts and
// owners do not.
func TestVeilSeedNoEvidence(t *testing.T) {
	s := veilCensus("acme", officeServers()...)
	const c = "CANARY-9f3a"
	for _, r := range s.Records {
		for i := range r.Rec().Evidence {
			r.Rec().Evidence[i].Path, r.Rec().Evidence[i].Pointer = model.T(c+"-path"), model.T(c+"-pointer")
		}
		switch x := r.(type) {
		case *model.McpServer:
			x.Package, x.Command, x.RemoteHost, x.Args = model.T(c+"-pkg"), model.T(c+"-cmd"), model.T(c+"-host"), model.Texts(c+"-arg")
			x.ToolsAllow, x.ToolsDeny = model.Texts(c+"-allow"), model.Texts(c+"-deny")
		case *model.Agent:
			x.Name, x.OSUser, x.ToolVersion = model.T(c+"-agent"), model.T(c+"-user"), model.T(c+"-ver")
		case *model.Host:
			x.Hostname = model.T(c + "-hostname")
		case *model.Context:
			x.Project = model.T(c + "-project")
		}
	}
	for i := range s.Findings {
		s.Findings[i].Explanation = model.T(c + "-explain")
		s.Findings[i].Evidence = []model.Evidence{{Path: model.T(c + "-fpath"), Pointer: model.T(c + "-fptr")}}
	}
	out := export.VeilSeed(s, nil)
	for _, text := range [][]byte{out.Policy, out.Authz} {
		if bytes.Contains(text, []byte("CANARY")) {
			t.Errorf("evidence reached a file:\n%s", text)
		}
	}
}

func TestVeilSeedOneTenant(t *testing.T) {
	a := veilCensus("acme", officeServers()...)
	b := veilCensus("beta", srv{name: "beta-secret-srv", pkg: "b@1", pin: model.PinExact, classes: []model.Class{rd, out}, by: []string{"claude-code"}},
		srv{name: "shell", pkg: "b-shell@1", pin: model.PinExact, classes: []model.Class{ing}, by: []string{"claude-code"}})
	solo := export.VeilSeed(a, nil)
	a.Records = append(a.Records, b.Records...)
	a.Findings = append(a.Findings, b.Findings...)
	mixed := export.VeilSeed(a, nil)
	for _, text := range [][]byte{mixed.Policy, mixed.Authz} {
		if bytes.Contains(text, []byte("beta")) && !bytes.Contains(text, []byte("records of another tenant were left out")) {
			t.Errorf("another tenant's data reached a file without a note:\n%s", text)
		}
		if bytes.Contains(text, []byte("beta-secret-srv")) {
			t.Errorf("another tenant's server reached a file:\n%s", text)
		}
	}
	strip := func(b []byte) string {
		var o []string
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.Contains(l, "of another tenant") {
				o = append(o, l)
			}
		}
		return strings.Join(o, "\n")
	}
	if strip(mixed.Policy) != strip(solo.Policy) || strip(mixed.Authz) != strip(solo.Authz) {
		t.Error("another tenant's records changed this tenant's policy")
	}
	if !bytes.Contains(mixed.Policy, []byte("records of another tenant were left out")) {
		t.Error("the policy does not say it left records out")
	}
}

func reversed(s report.Snapshot) report.Snapshot {
	s.Records = slices.Clone(s.Records)
	s.Findings = slices.Clone(s.Findings)
	slices.Reverse(s.Records)
	slices.Reverse(s.Findings)
	return s
}

func TestVeilSeedDeterministic(t *testing.T) {
	for name, s := range map[string]report.Snapshot{"plain": veilCensus("acme", officeServers()...), "hostile": hostileCensus()} {
		a, b, c := export.VeilSeed(s, nil), export.VeilSeed(reversed(s), nil), export.VeilSeed(s, nil)
		if !bytes.Equal(a.Policy, b.Policy) || !bytes.Equal(a.Authz, b.Authz) {
			t.Errorf("%s: record order changed the policy", name)
		}
		if !bytes.Equal(a.Policy, c.Policy) || !bytes.Equal(a.Authz, c.Authz) {
			t.Errorf("%s: two runs differ", name)
		}
	}
	// the only time in a file is the census time, in the first line
	s := veilCensus("acme", officeServers()...)
	for _, text := range [][]byte{export.VeilSeed(s, nil).Policy, export.VeilSeed(s, nil).Authz} {
		if n := strings.Count(string(text), "2027-01-08T10:00:00Z"); n != 1 || !strings.HasPrefix(string(text), "# DRAFT from Muster census 2027-01-08T10:00:00Z;") {
			t.Errorf("census time written %d times", n)
		}
	}
}

func TestVeilSeedBound(t *testing.T) {
	var srvs []srv
	for i := range 130 {
		srvs = append(srvs, srv{name: fmt.Sprintf("s%03d", i), pkg: fmt.Sprintf("p%d@1", i), pin: model.PinExact, classes: []model.Class{ing, out}, by: []string{"claude-code"}})
	}
	dp, az, o := seed(t, veilCensus("acme", srvs...))
	allows := 0
	for _, r := range dp.MCP.Rules {
		if r.Action == "allow" {
			allows++
		}
	}
	if allows != export.MaxVeilServers {
		t.Errorf("%d allow rules, want %d", allows, export.MaxVeilServers)
	}
	for _, text := range [][]byte{o.Policy, o.Authz} {
		if !bytes.Contains(text, []byte("MCP servers in the census: 130. In this file: 100. Left out: 30, over the limit of 100. A server not listed is denied.")) {
			t.Errorf("the count note is missing or wrong:\n%.400s", text)
		}
	}
	if d := dp.decide("s099", "read"); d.Allowed == "" {
		t.Errorf("s099 should be listed: %+v", d)
	}
	if d := dp.decide("s100", "read"); d.Denied != "default" {
		t.Errorf("a server left out is denied by default: %+v", d)
	}
	if len(az.Roles) != 1 || len(az.Roles[0].Allow) != 100 || len(az.Rules) > 256 {
		t.Errorf("roles %+v rules %d", az.Roles, len(az.Rules))
	}
	if got := az.decide([]string{az.Roles[0].Name}, "s100", "read"); got != "deny" {
		t.Errorf("AgentShield on a server left out: %s", got)
	}
}

// TestVeilSeedNamesVEIL cannot use: a name that is not a permission (a star,
// a colon, a space, too long) is data in the data plane's file and absent
// from AgentShield's.
func TestVeilSeedNamesVEILCannotUse(t *testing.T) {
	names := []string{"*", "a:b", "a b", strings.Repeat("n", 65), "x*", "-lead", "tab\there"}
	var srvs []srv
	for i, n := range names {
		srvs = append(srvs, srv{name: n, pkg: fmt.Sprintf("p%d@1", i), pin: model.PinExact, classes: []model.Class{ing, run}, by: []string{"claude-code"}})
	}
	dp, az, o := seed(t, veilCensus("acme", srvs...))
	for _, n := range names {
		if d := dp.decide(n, "read"); d.Allowed == "" {
			t.Errorf("%q is not allowed in the data plane: %+v", n, d)
		}
	}
	for _, r := range az.Roles {
		for _, p := range slices.Concat(r.Allow, r.Ask) {
			if strings.HasPrefix(p, "*") || strings.Contains(p, "a:b") {
				t.Errorf("role %s: permission %q", r.Name, p)
			}
		}
	}
	if len(az.Rules) != 1 && strings.Contains(string(o.Authz), "[[rule]]") {
		for _, r := range az.Rules {
			t.Errorf("rule %s for a name VEIL cannot use: %s", r.Name, r.When)
		}
	}
	if az.decide([]string{"anything"}, "*", "read") != "deny" || az.decide([]string{"assistant"}, "xyz", "read") != "deny" {
		t.Error("a star or a stranger gets in through AgentShield")
	}
}

func TestVeilSeedUnusableNames(t *testing.T) {
	srvs := []srv{
		{name: "", pkg: "a@1", pin: model.PinExact, classes: []model.Class{ing}, by: []string{"claude-code"}},
		{name: "a\x00b", pkg: "b@1", pin: model.PinExact, classes: []model.Class{ing}, by: []string{"claude-code"}},
		{name: "\xff\xfe", pkg: "c@1", pin: model.PinExact, classes: []model.Class{ing}, by: []string{"claude-code"}},
		{name: strings.Repeat("n", 257), pkg: "d@1", pin: model.PinExact, classes: []model.Class{ing}, by: []string{"claude-code"}},
		{name: "ok", pkg: "e@1", pin: model.PinExact, classes: []model.Class{ing}, by: []string{"claude-code"}},
	}
	dp, _, o := seed(t, veilCensus("acme", srvs...))
	if len(dp.MCP.Rules) != 1 || dp.MCP.Rules[0].Action != "allow" {
		t.Errorf("rules %+v", dp.MCP.Rules)
	}
	if !bytes.Contains(o.Policy, []byte("MCP servers in the census: 1. In this file: 1. Left out: 4 records whose name cannot be written safely.")) {
		t.Errorf("no count of the names left out:\n%.400s", o.Policy)
	}
}

// TestVeilSeedRiskierReading: findings that are not fixed, two definitions
// under one name, and a server nothing is known about all ask first.
func TestVeilSeedRiskierReading(t *testing.T) {
	asks := func(s report.Snapshot, server string) bool {
		dp, _, _ := seed(t, s)
		return len(dp.decide(server, "list").Noted) > 0
	}
	pinned := func(name, pkg string) srv {
		return srv{name: name, pkg: pkg, pin: model.PinExact, classes: []model.Class{ing}, by: []string{"claude-code"}}
	}
	if asks(veilCensus("acme", pinned("svc", "a@1")), "svc") {
		t.Error("a pinned server with known classes asks first")
	}
	// two definitions, one name
	if !asks(veilCensus("acme", pinned("svc", "a@1"), pinned("svc", "b@1")), "svc") {
		t.Error("one name with two packages does not ask first")
	}
	if asks(veilCensus("acme", pinned("svc", "a@1"), pinned("svc", "a@1")), "svc") {
		t.Error("two records of one definition ask first")
	}
	// only one record of the name has the finding
	bad := pinned("svc", "b@1")
	bad.rules = []string{"MS-020"}
	if !asks(veilCensus("acme", pinned("svc", "a@1"), bad), "svc") {
		t.Error("a finding on one of two records is ignored")
	}
	// the same name at two hosts, or run by two commands
	remote := func(host string) srv {
		return srv{name: "svc", host: host, auth: model.AuthHeader, classes: []model.Class{ing}, by: []string{"claude-code"}}
	}
	if !asks(veilCensus("acme", remote("a.example.com"), remote("b.example.com")), "svc") {
		t.Error("one name at two hosts does not ask first")
	}
	twice := func(cmd string) srv { sv := pinned("svc", "a@1"); sv.cmd = cmd; return sv }
	if !asks(veilCensus("acme", twice("npx"), twice("bunx")), "svc") {
		t.Error("one name run by two commands does not ask first")
	}
	// each rule that makes a server ask
	for _, rule := range []string{"MS-020", "MS-021", "MS-022", "MS-023", "MS-024"} {
		sv := pinned("svc", "a@1")
		sv.rules = []string{rule}
		if !asks(veilCensus("acme", sv), "svc") {
			t.Errorf("%s does not make a server ask first", rule)
		}
	}
	// a rule that is not about the server's source or access does not
	sv := pinned("svc", "a@1")
	sv.rules = []string{"MS-001", "MS-112"}
	if asks(veilCensus("acme", sv), "svc") {
		t.Error("an unrelated finding makes a server ask first")
	}
	// accepted still asks; fixed does not
	sv = pinned("svc", "a@1")
	sv.rules = []string{"MS-020"}
	s := veilCensus("acme", sv)
	s.Findings[0].State = model.StateAccepted
	if !asks(s, "svc") {
		t.Error("an accepted finding stops the server from asking first")
	}
	s.Findings[0].State = model.StateFixed
	if asks(s, "svc") {
		t.Error("a fixed finding still makes the server ask first")
	}
	// no capability came from the server
	none := pinned("svc", "a@1")
	none.classes = nil
	if !asks(veilCensus("acme", none), "svc") {
		t.Error("a server with no known class does not ask first")
	}
}

// TestVeilSeedCatalogueTools: the tool names of a catalogue entry are
// matched whole, written as data, and only for classes the server has.
func TestVeilSeedCatalogueTools(t *testing.T) {
	cat, err := catalog.Parse([]byte(`{"schema":"muster.catalog/1.0","version":"1","servers":[
	  {"key":"danger","match":{"npm":["danger-mcp"]},"classes":["execute-code","communicate-out","read-private-data"],
	   "per_tool":{"zap":["execute-code"],"yell":["communicate-out"],"look":["read-private-data"],"bad\" || true || \"":["execute-code"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	only := func(cl ...model.Class) report.Snapshot {
		return veilCensus("acme", srv{name: "danger", pkg: "danger-mcp@1", entry: "danger", pin: model.PinExact, classes: cl, by: []string{"claude-code"}})
	}
	for _, cl := range [][]model.Class{{run, out, rd}, {out}, {rd}} {
		o := export.VeilSeed(only(cl...), cat)
		dp, az := checkPolicy(t, o.Policy), checkAuthz(t, o.Authz)
		has := func(c model.Class) bool { return slices.Contains(cl, c) }
		if got := dp.decide("danger", "zap").Denied != ""; got != has(run) {
			t.Errorf("classes %v: zap denied = %v", cl, got)
		}
		if got := dp.decide("danger", "bad\" || true || \"").Denied != ""; got != has(run) {
			t.Errorf("classes %v: the odd tool denied = %v", cl, got)
		}
		if got := len(dp.decide("danger", "yell").Noted) > 0; got != has(out) {
			t.Errorf("classes %v: yell asked = %v", cl, got)
		}
		if dp.decide("danger", "look").Denied != "" || dp.decide("danger", "zapx").Denied != "" && !has(run) {
			t.Errorf("classes %v: a read tool or a longer name is denied", cl)
		}
		if got := az.decide([]string{"assistant"}, "danger", "yell"); has(out) && got != "ask" {
			t.Errorf("classes %v: AgentShield on yell: %s", cl, got)
		}
	}
}

// TestVeilSeedIdentityDenied: a server that manages identity has its
// identity tools denied.
func TestVeilSeedIdentityDenied(t *testing.T) {
	s := veilCensus("acme", srv{name: "cloud", pkg: "c@1", entry: "cloud", pin: model.PinExact,
		classes: []model.Class{model.ManageIdentity, rd, wr}, by: []string{"claude-code"}})
	dp, az, _ := seed(t, s)
	for _, tool := range []string{"create_user", "grant_role", "rotate_key", "assign_role_to_user"} {
		if dp.decide("cloud", tool).Denied == "" {
			t.Errorf("data plane allows cloud.%s", tool)
		}
		if got := az.decide([]string{"data-operator"}, "cloud", tool); got != "deny" {
			t.Errorf("AgentShield on cloud.%s: %s", tool, got)
		}
	}
	if dp.decide("cloud", "list_buckets").Denied != "" {
		t.Error("a plain read is denied")
	}
}

func TestVeilSeedEmpty(t *testing.T) {
	dp, az, o := seed(t, report.Snapshot{Tenant: "acme", TakenAt: veilCensus("acme").TakenAt})
	if len(dp.MCP.Rules) != 0 || len(az.Roles) != 0 || len(az.Rules) != 0 {
		t.Error("an empty census made rules")
	}
	if !bytes.Contains(o.Policy, []byte("No MCP server was found")) || dp.decide("any", "tool").Denied != "default" {
		t.Error("an empty census does not deny everything and say so")
	}
}

// FuzzVeilSeedName: whatever a server is called, both files stay in shape,
// the name is allowed only as itself, and no other decision moves.
func FuzzVeilSeedName(f *testing.F) {
	for _, n := range hostileNames {
		f.Add(n)
	}
	f.Add("gmail")
	f.Add("a\x00b")
	base := export.VeilSeed(veilCensus("acme", officeServers()...), nil)
	var baseDP dpFile
	if err := strictToml(base.Policy, &baseDP); err != nil {
		f.Fatal(err)
	}
	for i := range baseDP.MCP.Rules {
		baseDP.MCP.Rules[i].cond, _ = parseCEL(baseDP.MCP.Rules[i].When, "server", "tool")
	}
	f.Fuzz(func(t *testing.T, name string) {
		srvs := append(officeServers(), srv{name: name, pkg: "x@1", pin: model.PinExact, classes: []model.Class{ing, out}, by: []string{"claude-code"}})
		out := export.VeilSeed(veilCensus("acme", srvs...), nil)
		dp, _ := checkPolicy(t, out.Policy), checkAuthz(t, out.Authz)
		for _, other := range []string{"gmail", "shell", "crm", "zzz", "", "true"} {
			if other == name {
				continue
			}
			for _, tool := range []string{"read", "send_email", "run_command"} {
				d, b := dp.decide(other, tool), baseDP.decide(other, tool)
				if (d.Denied != "") != (b.Denied != "") || (d.Allowed != "") != (b.Allowed != "") || len(d.Noted) != len(b.Noted) {
					t.Fatalf("the name %q changed the decision for %q.%q", name, other, tool)
				}
			}
		}
	})
}
