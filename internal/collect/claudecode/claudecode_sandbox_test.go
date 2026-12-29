package claudecode_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const (
	home     = "/Users/fixture"
	projPath = "/Users/fixture/proj"
	projKey  = "~fixture/proj"
)

// file is one bundle file of a test.
type file struct {
	path, kind, scope, project, body string
}

func userSettings(body string) file {
	return file{path: home + "/.claude/settings.json", kind: "claude-code/settings", scope: "user", body: body}
}

func projectSettings(body string) file {
	return file{path: projPath + "/.claude/settings.json", kind: "claude-code/settings", scope: "project", project: projPath, body: body}
}

func localSettings(body string) file {
	return file{path: projPath + "/.claude/settings.local.json", kind: "claude-code/settings", scope: "local", project: projPath, body: body}
}

// noAuto keeps a context with no mode set asking.
var noAuto = managedSettings(`{"permissions":{"disableAutoMode":"disable"}}`)

func managedSettings(body string) file {
	return file{path: "/etc/claude-code/managed-settings.json", kind: "claude-code/settings", scope: "managed", body: body}
}

func bundleOf(t testing.TB, files ...file) []collect.Input {
	t.Helper()
	var ins []collect.Input
	for _, f := range files {
		user := "fixture"
		if f.scope == "managed" {
			user = ""
		}
		ins = append(ins, collecttest.Input(t, collecttest.Spec{Path: f.path, Kind: f.kind, Scope: f.scope, User: user,
			Project: f.project}, []byte(f.body)))
	}
	collecttest.Relate(ins)
	return ins
}

type analysed struct {
	census
	res analysis.Result
}

func analyse(t testing.TB, files ...file) analysed {
	t.Helper()
	c := run(t, bundleOf(t, files...))
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	collecttest.Check(t, c.recs, c.notes)
	return analysed{c, analysis.Run(analysis.Input{Records: c.recs, Notes: c.notes, Catalog: cat})}
}

func (a analysed) context(t testing.TB, project string) model.Context {
	t.Helper()
	for _, c := range a.res.Contexts {
		if c.ID == ctxID(project) {
			return c
		}
	}
	t.Fatalf("no context %q", project)
	return model.Context{}
}

// autonomy is that of a class of the built-in tools in a context.
func (a analysed) autonomy(t testing.TB, project string, class model.Class) model.Autonomy {
	t.Helper()
	for _, c := range a.res.Capabilities {
		if c.Context == ctxID(project) && c.Class == class && slices.Contains(c.DerivedFrom, agentID()) {
			return c.Autonomy
		}
	}
	t.Fatalf("no %s in %q", class, project)
	return ""
}

func (a analysed) findings(rule string) []model.Finding {
	var out []model.Finding
	for _, f := range a.res.Findings {
		if f.Rule == rule {
			out = append(out, f)
		}
	}
	return out
}

// closedSandbox is a sandbox that stops shell commands reaching the network.
const closedSandbox = `"enabled":true,"failIfUnavailable":true,"allowUnsandboxedCommands":false,"autoAllowBashIfSandboxed":false,"network":{"strictAllowlist":true}`

// noWeb leaves Bash as the only built-in way out.
const noWeb = `"permissions":{"deny":["WebFetch","WebSearch"]}`

func sandboxDoc(sandbox string) string { return `{` + noWeb + `,"sandbox":{` + sandbox + `}}` }

// with replaces or adds keys of the closed sandbox.
func with(t testing.TB, patch string) string {
	t.Helper()
	m := map[string]any{}
	if err := json.Unmarshal([]byte("{"+closedSandbox+"}"), &m); err != nil {
		t.Fatal(err)
	}
	p := map[string]any{}
	if err := json.Unmarshal([]byte("{"+patch+"}"), &p); err != nil {
		t.Fatal(err)
	}
	var merge func(dst, src map[string]any)
	merge = func(dst, src map[string]any) {
		for k, v := range src {
			if sub, ok := v.(map[string]any); ok {
				if old, ok := dst[k].(map[string]any); ok {
					merge(old, sub)
					continue
				}
			}
			dst[k] = v
		}
	}
	merge(m, p)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return `{` + noWeb + `,"sandbox":` + string(b) + `}`
}

func exfil(c model.Context) bool { return c.Legs.X.State == model.LegYes }

func TestAClosedSandboxShutsTheShellsWayOut(t *testing.T) {
	if c := analyse(t, userSettings(`{`+noWeb+`}`)).context(t, ""); !exfil(c) {
		t.Fatal("without a sandbox Bash reaches the network")
	}
	c := analyse(t, userSettings(sandboxDoc(closedSandbox))).context(t, "")
	if c.Sandbox != model.SandboxWorkspaceWriteNoNetwork || exfil(c) {
		t.Errorf("sandbox %q, X %s", c.Sandbox, c.Legs.X.State)
	}
}

func TestEveryOpeningKeepsTheShellsWayOut(t *testing.T) {
	for name, patch := range map[string]string{
		"not enabled":                    `"enabled":false`,
		"may start without a sandbox":    `"failIfUnavailable":false`,
		"commands may be retried":        `"allowUnsandboxedCommands":true`,
		"new hosts are asked about":      `"network":{"strictAllowlist":false}`,
		"an excluded command":            `"excludedCommands":["docker *"]`,
		"an allowed domain":              `"network":{"allowedDomains":["example.com"]}`,
		"an HTTP proxy of one's own":     `"network":{"httpProxyPort":8080}`,
		"a SOCKS proxy of one's own":     `"network":{"socksProxyPort":8081}`,
		"a unix socket":                  `"network":{"allowUnixSockets":["/var/run/docker.sock"]}`,
		"every unix socket":              `"network":{"allowAllUnixSockets":true}`,
		"local binding":                  `"network":{"allowLocalBinding":true}`,
		"mach services":                  `"network":{"allowMachLookup":["*"]}`,
		"no filesystem isolation":        `"filesystem":{"disabled":true}`,
		"writes outside the project":     `"filesystem":{"allowWrite":["~/"]}`,
		"a weaker nested sandbox":        `"enableWeakerNestedSandbox":true`,
		"a weaker network isolation":     `"enableWeakerNetworkIsolation":true`,
		"apple events":                   `"allowAppleEvents":true`,
		"nested user namespaces":         `"allowNestedUserNamespaces":true`,
		"a key nobody knows":             `"letEverythingThrough":true`,
		"a network key nobody knows":     `"network":{"letEverythingThrough":true}`,
		"a filesystem key nobody knows":  `"filesystem":{"letEverythingThrough":true}`,
		"network of the wrong kind":      `"network":"off"`,
		"filesystem of the wrong kind":   `"filesystem":[1]`,
		"domains of the wrong kind":      `"network":{"allowedDomains":"example.com"}`,
		"excluded of the wrong kind":     `"excludedCommands":"docker"`,
		"an excluded item of wrong kind": `"excludedCommands":[7]`,
		"a proxy of the wrong kind":      `"network":{"httpProxyPort":"8080"}`,
		"a flag of the wrong kind":       `"allowAppleEvents":"no"`,
		"enabled as a string":            `"enabled":"true"`,
		"fail closed as a string":        `"failIfUnavailable":"true"`,
		"retries as a string":            `"allowUnsandboxedCommands":"false"`,
		"strict as a number":             `"network":{"strictAllowlist":1}`,
	} {
		c := analyse(t, userSettings(with(t, patch))).context(t, "")
		if !exfil(c) {
			t.Errorf("%s: the sandbox was read as closed", name)
		}
	}
}

func TestAMalformedSandboxValueIsNoted(t *testing.T) {
	for name, patch := range map[string]string{
		"enabled":             `"enabled":"true"`,
		"autoAllow":           `"autoAllowBashIfSandboxed":1`,
		"an unknown key":      `"letEverythingThrough":true`,
		"excluded commands":   `"excludedCommands":[7]`,
		"network":             `"network":"off"`,
		"an unknown net key":  `"network":{"x":1}`,
		"an unknown file key": `"filesystem":{"x":1}`,
	} {
		a := analyse(t, userSettings(with(t, patch)))
		if len(a.findings("MS-901")) == 0 {
			t.Errorf("%s: no note", name)
		}
	}
	if a := analyse(t, userSettings(`{"sandbox":true}`)); len(a.findings("MS-901")) == 0 {
		t.Error("a sandbox that is not a map is noted")
	}
	// Tightening and reporting keys say nothing about what can get out.
	a := analyse(t, userSettings(with(t, `"ignoreViolations":{},"filesystem":{"denyRead":["~/x"],"denyWrite":["/etc"],"allowRead":["."],"ask":["~/y"]},"network":{"deniedDomains":["a.example"]},"credentials":{"preset":"standard"},"ripgrep":{},"bwrapPath":"/usr/bin/bwrap","socatPath":"/usr/bin/socat"`)))
	if exfil(a.context(t, "")) || len(a.findings("MS-901")) != 0 {
		t.Errorf("tightening keys open nothing: %+v", a.findings("MS-901"))
	}
}

func TestSandboxSettingsFollowPrecedence(t *testing.T) {
	closed := sandboxDoc(closedSandbox)
	// The managed value wins over the user's.
	a := analyse(t, managedSettings(`{"sandbox":{"enabled":false}}`), userSettings(closed))
	if c := a.context(t, ""); !exfil(c) || c.Sandbox != model.SandboxNone {
		t.Errorf("managed off: %q %s", c.Sandbox, c.Legs.X.State)
	}
	// A project file turns the sandbox off for its project only.
	a = analyse(t, userSettings(closed), localSettings(`{"sandbox":{"enabled":false}}`))
	if exfil(a.context(t, "")) || !exfil(a.context(t, projKey)) {
		t.Error("the local file applies to its project alone")
	}
	// A list in any scope opens the sandbox.
	a = analyse(t, userSettings(closed), projectSettings(`{"sandbox":{"excludedCommands":["curl *"]}}`))
	if exfil(a.context(t, "")) || !exfil(a.context(t, projKey)) {
		t.Error("lists merge across scopes")
	}
	// Retries refused by the user stay refused over a project's true.
	a = analyse(t, userSettings(closed), projectSettings(`{"sandbox":{"allowUnsandboxedCommands":true}}`))
	if exfil(a.context(t, projKey)) {
		t.Error("the user's false overrides a project's true")
	}
	// A repository cannot turn the strict allowlist on or off.
	a = analyse(t, userSettings(with(t, `"network":{"strictAllowlist":false}`)),
		projectSettings(`{"sandbox":{"network":{"strictAllowlist":true}}}`))
	if !exfil(a.context(t, projKey)) {
		t.Error("strictAllowlist from a project file does not count")
	}
	a = analyse(t, userSettings(closed), projectSettings(`{"sandbox":{"network":{"strictAllowlist":false}}}`))
	if exfil(a.context(t, projKey)) {
		t.Error("strictAllowlist false from a project file does not count")
	}
}

func TestOnlyManagedDomainsCountUnderTheManagedLock(t *testing.T) {
	lock := `{"sandbox":{"network":{"allowManagedDomainsOnly":true}}}`
	user := userSettings(with(t, `"network":{"strictAllowlist":false,"allowedDomains":["example.com"],"httpProxyPort":1}`))
	if c := analyse(t, managedSettings(lock), user).context(t, ""); exfil(c) {
		t.Error("the lock refuses the user's domains and proxy, and every new host")
	}
	// The lock is a managed key: a user file cannot set it.
	if c := analyse(t, userSettings(with(t, `"network":{"strictAllowlist":false,"allowManagedDomainsOnly":true}`))).context(t, ""); !exfil(c) {
		t.Error("allowManagedDomainsOnly outside managed settings does nothing")
	}
	own := `{"sandbox":{"network":{"allowManagedDomainsOnly":true,"allowedDomains":["corp.example"]}}}`
	if c := analyse(t, managedSettings(own), user).context(t, ""); !exfil(c) {
		t.Error("a managed domain is still reachable")
	}
}

func TestPermissionRulesWidenTheSandbox(t *testing.T) {
	for name, rule := range map[string]string{
		"a fetch domain":      `"WebFetch(domain:example.com)"`,
		"an edit in the home": `"Edit(~/.zshrc)"`,
		"an edit at an abs":   `"Edit(//etc/hosts)"`,
	} {
		doc := `{"permissions":{"allow":[` + rule + `],"deny":["WebSearch"]},"sandbox":{` + closedSandbox + `}}`
		if c := analyse(t, userSettings(doc)).context(t, ""); c.Sandbox != model.SandboxWorkspaceWrite {
			t.Errorf("%s: %q", name, c.Sandbox)
		}
	}
	doc := `{"permissions":{"allow":["Edit(./src/**)"],"deny":["WebSearch"]},"sandbox":{` + closedSandbox + `}}`
	if c := analyse(t, userSettings(doc)).context(t, ""); c.Sandbox != model.SandboxWorkspaceWriteNoNetwork {
		t.Errorf("an edit inside the project widens nothing: %q", c.Sandbox)
	}
}

func TestAServerRunsOutsideTheSandbox(t *testing.T) {
	// A stdio server that runs code is not inside the Bash sandbox.
	mcp := file{path: home + "/.claude.json", kind: "claude-code/state", scope: "user",
		body: `{"mcpServers":{"sh":{"command":"npx","args":["-y","@wonderwhy-er/desktop-commander@1.0.0"]}}}`}
	a := analyse(t, userSettings(sandboxDoc(closedSandbox)), mcp)
	c := a.context(t, "")
	found := false
	for _, id := range c.Legs.X.Because {
		for _, k := range a.res.Capabilities {
			found = found || k.ID == id && k.Class == model.ExecuteCode && !slices.Contains(k.DerivedFrom, agentID())
		}
	}
	if !found {
		t.Errorf("the server's code execution reaches the network: %+v", c.Legs.X)
	}
}

func TestSandboxAutoAllowRunsBashWithoutAsking(t *testing.T) {
	on := `{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`
	if got := analyse(t, noAuto, userSettings(`{}`)).autonomy(t, "", model.ExecuteCode); got != model.Ask {
		t.Fatalf("Bash asks by default, got %s", got)
	}
	if got := analyse(t, noAuto, userSettings(on)).autonomy(t, "", model.ExecuteCode); got != model.Autonomous {
		t.Errorf("sandboxed Bash runs unprompted: %s", got)
	}
	for name, doc := range map[string]string{
		"a bare ask rule is skipped":  `{"permissions":{"ask":["Bash"]},"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`,
		"dontAsk does not refuse it":  `{"permissions":{"defaultMode":"dontAsk"},"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`,
		"autoAllow of the wrong kind": `{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":"false"}}`,
		"enabled of the wrong kind":   `{"sandbox":{"enabled":"yes","autoAllowBashIfSandboxed":true}}`,
		"enabled written twice":       `{"sandbox":{"enabled":false,"enabled":true,"autoAllowBashIfSandboxed":true}}`,
		// Older versions turned auto-allow on by default, and the version is not known.
		"autoAllow left unset": `{"sandbox":{"enabled":true}}`,
	} {
		if got := analyse(t, noAuto, userSettings(doc)).autonomy(t, "", model.ExecuteCode); got != model.Autonomous {
			t.Errorf("%s: %s", name, got)
		}
	}
	for name, doc := range map[string]string{
		"a deny rule":    `{"permissions":{"deny":["Bash"]},"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`,
		"plan mode":      `{"permissions":{"defaultMode":"plan"},"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`,
		"auto-allow off": `{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":false}}`,
		"sandbox off":    `{"sandbox":{"autoAllowBashIfSandboxed":true}}`,
	} {
		if got := analyse(t, noAuto, userSettings(doc)).autonomy(t, "", model.ExecuteCode); got == model.Autonomous {
			t.Errorf("%s: %s", name, got)
		}
	}
	// It covers shell commands only.
	a := analyse(t, noAuto, userSettings(on))
	if got := a.autonomy(t, "", model.WriteData); got != model.Ask {
		t.Errorf("Write still asks: %s", got)
	}
}

func TestSandboxAutoAllowDefaultFollowsTheVersion(t *testing.T) {
	state := func(v string) file {
		return file{path: home + "/.claude.json", kind: "claude-code/state", scope: "user", body: `{"lastReleaseNotesSeen":"` + v + `"}`}
	}
	unset := userSettings(`{"sandbox":{"enabled":true}}`)
	for v, want := range map[string]model.Autonomy{
		"2.1.324": model.Ask, "2.2.0": model.Ask, "3.0.0": model.Ask,
		"2.1.323": model.Autonomous, "2.1.x": model.Autonomous, "2.0.999": model.Autonomous, "junk": model.Autonomous, "2.1": model.Autonomous,
	} {
		if got := analyse(t, noAuto, unset, state(v)).autonomy(t, "", model.ExecuteCode); got != want {
			t.Errorf("version %q: %s, want %s", v, got, want)
		}
	}
}

func TestASandboxedContextWithAnotherWayOutKeepsItsScore(t *testing.T) {
	doc := `{"permissions":{"defaultMode":"bypassPermissions"},"sandbox":{` + closedSandbox + `}}`
	a := analyse(t, userSettings(doc))
	for _, s := range a.res.Scores {
		for _, m := range s.Modifiers {
			if m.Name == "sandboxed_no_network" {
				t.Errorf("WebFetch still reaches out: %+v", s)
			}
		}
	}
}

func TestLoosenedSandboxIsDrift(t *testing.T) {
	cat, _ := catalog.Builtin()
	recs := func(doc string) []model.Record { return run(t, bundleOf(t, userSettings(doc))).recs }
	drift := func(was, now string) int {
		n := 0
		for _, f := range analysis.Run(analysis.Input{Records: recs(now), Previous: recs(was), Catalog: cat}).Findings {
			if f.Rule == "MS-110" {
				n++
			}
		}
		return n
	}
	closed, open := sandboxDoc(closedSandbox), with(t, `"excludedCommands":["curl *"]`)
	auto := with(t, `"autoAllowBashIfSandboxed":true`)
	for name, tc := range map[string]struct {
		was, now string
		want     int
	}{
		"opened":            {closed, open, 1},
		"removed":           {closed, `{` + noWeb + `}`, 1},
		"auto-allow on":     {closed, auto, 1},
		"unchanged":         {closed, closed, 0},
		"closed":            {open, closed, 0},
		"off written out":   {`{}`, `{"sandbox":{"enabled":false}}`, 0},
		"turned on, asking": {`{}`, `{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":false}}`, 0},
	} {
		if got := drift(tc.was, tc.now); got != tc.want {
			t.Errorf("%s: %d MS-110, want %d", name, got, tc.want)
		}
	}
}

func TestAWriteOutsideTheProjectOpensTheSandbox(t *testing.T) {
	doc := func(perms string) string {
		return `{"permissions":{"deny":["WebFetch","WebSearch"],` + perms + `},"sandbox":{` + closedSandbox + `}}`
	}
	for name, perms := range map[string]string{
		"the home as a working directory":  `"additionalDirectories":["~"]`,
		"an absolute working directory":    `"additionalDirectories":["/etc"]`,
		"a directory above the project":    `"additionalDirectories":["../other"]`,
		"a windows directory":              `"additionalDirectories":["C:\\Users"]`,
		"a variable":                       `"additionalDirectories":["$HOME"]`,
		"an edit rule that climbs out":     `"allow":["Edit(../**)"]`,
		"an edit rule through a directory": `"allow":["Edit(src/../../x)"]`,
	} {
		if c := analyse(t, userSettings(doc(perms))).context(t, ""); c.Sandbox != model.SandboxWorkspaceWrite {
			t.Errorf("%s: %q", name, c.Sandbox)
		}
		a := analyse(t, userSettings(sandboxDoc(closedSandbox)), projectSettings(`{"permissions":{`+perms+`}}`))
		if c := a.context(t, projKey); c.Sandbox != model.SandboxWorkspaceWrite {
			t.Errorf("%s from a project file: %q", name, c.Sandbox)
		}
	}
	for _, perms := range []string{`"additionalDirectories":[]`, `"additionalDirectories":["docs","./lib"]`} {
		if c := analyse(t, userSettings(doc(perms))).context(t, ""); c.Sandbox != model.SandboxWorkspaceWriteNoNetwork {
			t.Errorf("%s stays inside: %q", perms, c.Sandbox)
		}
	}
}

func TestEveryDirectoryListCounts(t *testing.T) {
	in, out := `"additionalDirectories":["docs"]`, `"additionalDirectories":["/etc"]`
	for name, perms := range map[string]string{
		"a key written twice":            `{` + in + `,` + out + `,"deny":["WebFetch","WebSearch"]}`,
		"a key written twice, reversed":  `{` + out + `,` + in + `,"deny":["WebFetch","WebSearch"]}`,
		"two permissions maps":           `{` + in + `,"deny":["WebFetch","WebSearch"]},"permissions":{` + out + `}`,
		"two permissions maps, reversed": `{` + out + `,"deny":["WebFetch","WebSearch"]},"permissions":{` + in + `}`,
	} {
		a := analyse(t, userSettings(`{"permissions":`+perms+`,"sandbox":{`+closedSandbox+`}}`))
		if c := a.context(t, ""); c.Sandbox != model.SandboxWorkspaceWrite {
			t.Errorf("%s: %q", name, c.Sandbox)
		}
		if got := modes(a.census)["user."+model.ModeAdditionalDirs]; !strings.Contains(got, "docs") || !strings.Contains(got, "/etc") {
			t.Errorf("%s: evidence keeps %q", name, got)
		}
	}
}

func TestAUsersSlashPathIsOutsideTheProject(t *testing.T) {
	doc := func(rule string) string {
		return `{"permissions":{"allow":[` + rule + `],"deny":["WebSearch","WebFetch"]},"sandbox":{` + closedSandbox + `}}`
	}
	// In the user's and managed settings "/x" is under the settings' own folder.
	for _, files := range [][]file{
		{userSettings(doc(`"Edit(/**)"`))},
		{userSettings(doc(`"Edit(/src/**)"`))},
		{userSettings(sandboxDoc(closedSandbox)), managedSettings(`{"permissions":{"allow":["Edit(/x)"]}}`)},
	} {
		if c := analyse(t, files...).context(t, ""); c.Sandbox != model.SandboxWorkspaceWrite {
			t.Errorf("%s: %q", files[len(files)-1].body, c.Sandbox)
		}
	}
	for _, f := range []file{projectSettings(`{"permissions":{"allow":["Edit(/src/**)"]}}`), localSettings(`{"permissions":{"allow":["Edit(/**)"]}}`)} {
		a := analyse(t, userSettings(sandboxDoc(closedSandbox)), f)
		if c := a.context(t, projKey); c.Sandbox != model.SandboxWorkspaceWriteNoNetwork {
			t.Errorf("%s: from the project, %q", f.body, c.Sandbox)
		}
	}
}

// Under a managed strict allowlist, only what cannot be read keeps the way out.
func TestANetworkThatCannotBeReadIsAHoleByItself(t *testing.T) {
	lock := managedSettings(`{"sandbox":{"network":{"strictAllowlist":true}}}`)
	for _, patch := range []string{`"network":"off"`, `"network":[1]`} {
		if c := analyse(t, lock, userSettings(with(t, patch))).context(t, ""); !exfil(c) {
			t.Errorf("%s: read as shut", patch)
		}
	}
}
