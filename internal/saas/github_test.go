package saas

import (
	"bytes"
	"compress/gzip"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestGitHubOtherOrgRefused(t *testing.T) {
	other := strings.Replace(ghInstall("2", "101", "docs-bot", "selected", `{"contents":"read"}`, ""), `"login":"acme"`, `"login":"globex"`, 1)
	_, _, err := readFor(GitHub, ghAccount, jfile(GitHubInstallations, ghDoc(2, ghInstall("1", "100", "a", "all", `{"contents":"read"}`, ""), other)))
	refusedWith(t, err, "another organisation")
	refusedWith(t, err, `"globex"`)
	// Logins are not case sensitive.
	upper := strings.Replace(ghInstall("1", "100", "a", "all", `{"contents":"read"}`, ""), `"login":"acme"`, `"login":"ACME"`, 1)
	mustRead(t, GitHub, ghAccount, jfile(GitHubInstallations, ghDoc(1, upper)))
	// A file with no account.login is refused: the member is required.
	noLogin := `[{"total_count":1,"installations":[{"id":1,"app_id":1,"repository_selection":"all","permissions":{}}]}]`
	_, _, err = readFor(GitHub, ghAccount, jfile(GitHubInstallations, noLogin))
	refusedWith(t, err, "no column or member for account")
}

func TestGitHubMissingPageRefused(t *testing.T) {
	a := ghInstall("1", "100", "a", "all", `{"contents":"read"}`, "")
	b := ghInstall("2", "101", "b", "selected", `{"contents":"read"}`, "")
	_, _, err := readFor(GitHub, ghAccount, jfile(GitHubInstallations, ghDoc(3, a, b)))
	refusedWith(t, err, "partial")
	// Pages given as separate files are counted together.
	imp, notices := mustRead(t, GitHub, ghAccount, jfile(GitHubInstallations, ghDoc(2, a)), jfile(GitHubInstallations, ghDoc(2, b)))
	if imp.Partial || len(imp.Rows.Installations) != 2 || !containsNotice(notices, "joined from 2 files") {
		t.Errorf("%v %+v", notices, imp.Files)
	}
	_, _, err = readFor(GitHub, ghAccount, jfile(GitHubInstallations, ghDoc(2, a)), jfile(GitHubInstallations, ghDoc(3, b)))
	refusedWith(t, err, "partial")
	// A single page that is a plain object, as gh writes it without --slurp.
	imp, _ = mustRead(t, GitHub, ghAccount, jfile(GitHubInstallations, `{"total_count":1,"installations":[`+a+`]}`))
	if len(imp.Rows.Installations) != 1 {
		t.Errorf("%+v", imp.Rows)
	}
}

func TestGitHubConcatenatedPagesRefused(t *testing.T) {
	a := ghInstall("1", "100", "a", "all", `{"contents":"read"}`, "")
	page := `{"total_count":1,"installations":[` + a + `]}`
	_, _, err := readFor(GitHub, ghAccount, jfile(GitHubInstallations, page+"\n"+page))
	refusedWith(t, err, "malformed JSON")
	refusedWith(t, err, "gh api --paginate --slurp")
	_, _, err = readFor(GitHub, ghAccount, jfile(GitHubInstallations, page+page))
	refusedWith(t, err, "gh api --paginate --slurp")
	_, _, err = readFor(GitHub, ghAccount, jfile(GitHubInstallations, `{"message":"Bad credentials","documentation_url":"https://docs.github.com/rest","status":"401"}`))
	refusedWith(t, err, "vendor error response")
}

func TestGitHubPermissionKeySecretRedacted(t *testing.T) {
	eng, key := testKey(t)
	secret := "ghp_" + strings.Repeat("K", 36)
	row := ghInstall("1", "100", "a", "all", `{"contents":"read","`+secret+`":"write"}`, "")
	imp, _ := mustRead(t, GitHub, ghAccount, jfile(GitHubInstallations, ghDoc(1, row)))
	if !strings.Contains(marshal(t, imp), `"name":"`+secret) {
		t.Fatal("the pair holds the name as a value")
	}
	if strings.Contains(marshal(t, imp), `"`+secret+`":`) {
		t.Error("a permission name must never be a map key in the stored form")
	}
	out, n, err := Encode(imp, eng, key)
	if err != nil || n == 0 {
		t.Fatalf("%v, %d replaced", err, n)
	}
	zr, _ := gzip.NewReader(bytes.NewReader(out))
	var raw bytes.Buffer
	raw.ReadFrom(zr)
	if strings.Contains(raw.String(), secret) {
		t.Error("a token shape in a permission name was stored")
	}
	back, err := Decode(out)
	if err != nil || len(back.Rows.Installations[0].Permissions) != 2 {
		t.Errorf("%v %+v", err, back)
	}
}

func TestGitHubAgentsAndPermissions(t *testing.T) {
	imp, notices := mustRead(t, GitHub, ghAccount, githubSet("zz")...)
	res := recordsOf(t, imp)
	deploy := agentNamed(res, "deploy-copilot")
	if deploy == nil || deploy.Tool != "github-app" || deploy.Confidence != model.Inferred || mode(deploy, model.ModeSaaSAppID) != "100" {
		t.Fatalf("%+v", deploy)
	}
	want := []string{"managed saas:application::contents:write", "managed saas:application::metadata:read", "managed saas:application::workflows:write"}
	if got := permsOf(res, deploy); !slices.Equal(got, want) {
		t.Errorf("permissions %v", got)
	}
	if mode(deploy, model.ModeSaaSReach) != "tenant" || mode(deploy, model.ModeSaaSBroad) != "workflows:write" {
		t.Errorf("modes %+v", deploy.Modes)
	}
	if deploy.Owner != model.OwnerID("acme", "alice") || mode(deploy, model.ModeSaaSOwnerState) != "unchecked" || deploy.OwnerSource != model.OwnerSaaSDeclared {
		t.Errorf("the actor of the install event is the owner, unchecked: %q %q", deploy.Owner, mode(deploy, model.ModeSaaSOwnerState))
	}
	if agentNamed(res, "docs-bot") != nil {
		t.Error("an app with contents:write and no agent name is not an agent")
	}
	if len(imp.RulesNotEvaluated) != 0 || !containsNotice(notices, "180 days") || !containsNotice(notices, "1 events of other actions were left out") {
		t.Errorf("%v %+v", notices, imp.RulesNotEvaluated)
	}
	for _, r := range res.Records {
		if o, ok := r.(*model.Owner); ok && strings.Contains(o.Principal.Raw(), "bot") {
			t.Errorf("a bot became an owner: %+v", o)
		}
	}
}

func TestGitHubSelectedReposAndSuspended(t *testing.T) {
	sel := ghInstall("1", "100", "triage-copilot", "selected", `{"issues":"write"}`, "")
	susp := ghInstall("2", "101", "sleepy-copilot", "all", `{"workflows":"write"}`, `,"suspended_at":"2026-02-01T00:00:00Z"`)
	odd := ghInstall("3", "102", "odd-copilot", "everything", `{"issues":"write"}`, "")
	imp, _ := mustRead(t, GitHub, ghAccount, jfile(GitHubInstallations, ghDoc(3, sel, susp, odd)))
	res := recordsOf(t, imp)
	if a := agentNamed(res, "triage-copilot"); a == nil || mode(a, model.ModeSaaSReach) != "users" || mode(a, model.ModeSaaSState) != "enabled" {
		t.Errorf("selected repositories: %+v", a)
	}
	if a := agentNamed(res, "sleepy-copilot"); a == nil || mode(a, model.ModeSaaSState) != "disabled" || mode(a, model.ModeSaaSReach) != "tenant" {
		t.Errorf("a suspended installation is listed, as disabled: %+v", a)
	}
	if a := agentNamed(res, "odd-copilot"); a == nil || mode(a, model.ModeSaaSReach) != "tenant" {
		t.Errorf("a repository_selection that says neither takes the riskier reading: %+v", a)
	}
	if len(res.Notes) != 1 || res.Notes[0].Pointer.Raw() != "repository_selection" {
		t.Errorf("notes %+v", res.Notes)
	}
}

func TestGitHubInstallersAndOwners(t *testing.T) {
	inst := jfile(GitHubInstallations, ghDoc(1, ghInstall("1", "100", "deploy-copilot", "selected", `{"issues":"write"}`, "")))
	audit := func(events ...string) File { return jfile(GitHubAudit, "["+strings.Join(events, ",")+"]") }
	ev := func(actor, name string) string {
		return `{"action":"integration_installation.create","actor":"` + actor + `","name":"` + name + `"}`
	}
	cases := map[string]struct {
		audit File
		owner string
		state string
	}{
		"one installer":                    {audit(ev("alice", "deploy-copilot")), "alice", "unchecked"},
		"the same installer twice":         {audit(ev("alice", "deploy-copilot"), ev("alice", "deploy-copilot")), "alice", "unchecked"},
		"two installers":                   {audit(ev("alice", "deploy-copilot"), ev("bob", "deploy-copilot")), "", "none"},
		"a shared account":                 {audit(ev("admin", "deploy-copilot")), "", "disabled"},
		"a bot":                            {audit(ev("github-actions[bot]", "deploy-copilot")), "", "disabled"},
		"an event of another app":          {audit(ev("alice", "other-app")), "", "none"},
		"integration names the app":        {audit(`{"action":"integration_installation.create","actor":"carol","integration":"Deploy-Copilot"}`), "carol", "unchecked"},
		"another action is not an install": {audit(`{"action":"integration_installation.destroy","actor":"alice","name":"deploy-copilot"}`), "", "none"},
	}
	for name, tc := range cases {
		imp, _ := mustRead(t, GitHub, ghAccount, inst, tc.audit)
		a := agentNamed(recordsOf(t, imp), "deploy-copilot")
		if a == nil {
			t.Errorf("%s: no agent", name)
			continue
		}
		if got := mode(a, model.ModeSaaSOwnerState); got != tc.state {
			t.Errorf("%s: state %q, want %q", name, got, tc.state)
		}
		if (tc.owner == "") != (a.Owner == "") || tc.owner != "" && a.Owner != model.OwnerID("acme", tc.owner) {
			t.Errorf("%s: owner %q", name, a.Owner)
		}
	}
	imp, notices := mustRead(t, GitHub, ghAccount, inst)
	if !containsNotice(notices, "no github-audit file was given") {
		t.Errorf("%v", notices)
	}
	if a := agentNamed(recordsOf(t, imp), "deploy-copilot"); a == nil || a.Owner != "" {
		t.Errorf("%+v", a)
	}
	imp, _ = mustRead(t, GitHub, ghAccount, inst, audit(ev("alice", "deploy-copilot"), ev("bob", "deploy-copilot")))
	if a := agentNamed(recordsOf(t, imp), "deploy-copilot"); a == nil || !strings.Contains(mode(a, model.ModeSaaSOwnerDetail), "2 users installed the app") {
		t.Errorf("%+v", a)
	}
}

func TestGitHubAppNeedsAnIdOrSlug(t *testing.T) {
	doc := `[{"total_count":1,"installations":[{"id":1,"account":{"login":"acme"},"repository_selection":"all","permissions":{}}]}]`
	_, _, err := readFor(GitHub, ghAccount, jfile(GitHubInstallations, doc))
	refusedWith(t, err, "no column or member for any of appId, appSlug")
}

func TestGitHubInstallationPermissionLimit(t *testing.T) {
	var perms []string
	for i := 0; i <= maxInstallPermissions; i++ {
		perms = append(perms, `"p`+itoa(i)+`":"read"`)
	}
	_, _, err := readFor(GitHub, ghAccount, jfile(GitHubInstallations, ghDoc(1, ghInstall("1", "1", "a", "all", "{"+strings.Join(perms, ",")+"}", ""))))
	refusedWith(t, err, "1001 permissions; the limit is 1000")
}

func TestGitHubInstallerMatchedWithoutCase(t *testing.T) {
	inst := jfile(GitHubInstallations, ghDoc(1, ghInstall("1", "100", "Deploy-Copilot", "selected", `{"issues":"write"}`, "")))
	audit := jfile(GitHubAudit, `[{"action":"integration_installation.create","actor":"alice","name":"deploy-COPILOT"}]`)
	imp, _ := mustRead(t, GitHub, ghAccount, inst, audit)
	if a := agentNamed(recordsOf(t, imp), "Deploy-Copilot"); a == nil || a.Owner != model.OwnerID("acme", "alice") {
		t.Errorf("an app name differing only in case was not matched: %+v", a)
	}
}
