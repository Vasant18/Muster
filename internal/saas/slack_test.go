package saas

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestSlackApprovedIsNotInstalled(t *testing.T) {
	imp, _ := mustRead(t, Slack, slackAccount, jfile(SlackApproved, slackApproved("")))
	res := recordsOf(t, imp)
	a := agentNamed(res, "Claude Helper")
	if a == nil || a.Confidence != model.Presumed || mode(a, model.ModeSaaSWhy) != "name:claude" {
		t.Fatalf("an approved app that is not installed is presumed at most, never inferred or observed: %+v", a)
	}
	// The same app in the installed list is an inferred agent.
	both := []File{file(SlackApps, "App ID,App name,Scopes\nA9,Claude Helper,chat:write\n"), jfile(SlackApproved, slackApproved(""))}
	imp, _ = mustRead(t, Slack, slackAccount, both...)
	a = agentNamed(recordsOf(t, imp), "Claude Helper")
	if a == nil || a.Confidence != model.Inferred {
		t.Errorf("an installed app named like an agent is inferred: %+v", a)
	}
	// Nothing in Slack says an app is an agent.
	for _, ag := range recordsOf(t, imp).Records {
		if x, ok := ag.(*model.Agent); ok && x.Confidence == model.Observed {
			t.Errorf("an observed Slack agent: %+v", x)
		}
	}
}

func TestSlackApproverNeverOwner(t *testing.T) {
	imp, notices := mustRead(t, Slack, slackAccount, slackSet("zz")...)
	if strings.Contains(marshal(t, imp), "U77") {
		t.Error("last_resolved_by was read")
	}
	res := recordsOf(t, imp)
	for _, r := range res.Records {
		if _, ok := r.(*model.Owner); ok {
			t.Errorf("an Owner record came from a list that names no owner: %+v", r)
		}
		if a, ok := r.(*model.Agent); ok && (a.Owner != "" || mode(a, model.ModeSaaSOwnerState) != "none") {
			t.Errorf("%s has owner %q state %q", a.Name.Raw(), a.Owner, mode(a, model.ModeSaaSOwnerState))
		}
	}
	if !containsNotice(notices, "owners come from owners.csv only") {
		t.Error("the import must say who names the owners")
	}
}

func TestSlackCursorRefused(t *testing.T) {
	_, _, err := readFor(Slack, slackAccount, jfile(SlackApproved, slackApproved("dGVhbTpDMDYx")))
	refusedWith(t, err, "partial")
	// A second page without a cursor completes the set.
	imp, notices := mustRead(t, Slack, slackAccount, jfile(SlackApproved, slackApproved("dGVhbTpDMDYx")),
		jfile(SlackApproved, strings.Replace(slackApproved(""), "A9", "A8", 1)))
	if imp.Partial || len(imp.Rows.SlackApps) != 2 || !containsNotice(notices, "joined from 2 pages") {
		t.Errorf("%v %+v", notices, imp.Files)
	}
	// Pages kept together in one array are one file: the last one has no cursor.
	pages := "[" + slackApproved("c1") + "," + strings.Replace(slackApproved(""), "A9", "A7", 1) + "]"
	imp, _ = mustRead(t, Slack, slackAccount, jfile(SlackApproved, pages))
	if imp.Partial || len(imp.Rows.SlackApps) != 2 {
		t.Errorf("an array of pages: %+v", imp.Rows.SlackApps)
	}
	_, _, err = readFor(Slack, slackAccount, jfile(SlackApproved, "["+slackApproved("c1")+","+slackApproved("c2")+"]"))
	refusedWith(t, err, "partial")
}

func TestSlackErrorResponseRefused(t *testing.T) {
	for _, doc := range []string{`{"ok":false,"error":"missing_scope","needed":"admin.apps:read"}`, `{"ok":false}`, `[{"ok":false,"error":"x"}]`} {
		_, _, err := readFor(Slack, slackAccount, jfile(SlackApproved, doc))
		refusedWith(t, err, "vendor error response")
	}
	imp, _ := mustRead(t, Slack, slackAccount, jfile(SlackApproved, `{"ok":true,"approved_apps":[],"response_metadata":{"next_cursor":""}}`))
	if imp.Files[0].Rows != 0 {
		t.Errorf("an empty list is an empty list: %+v", imp.Files[0])
	}
}

func TestSlackScopesAndTokens(t *testing.T) {
	imp, _ := mustRead(t, Slack, slackAccount, slackSet("zz")...)
	res := recordsOf(t, imp)
	notes := agentNamed(res, "Notes Copilot")
	want := []string{"user saas:delegated::channels:history", "user saas:delegated::chat:write"}
	if got := permsOf(res, notes); !slices.Equal(got, want) {
		t.Errorf("an installed list names no token type: every scope is delegated: %v", got)
	}
	claude := agentNamed(res, "Claude Helper")
	want = []string{"managed saas:application::channels:history", "managed saas:application::chat:write"}
	if got := permsOf(res, claude); !slices.Equal(got, want) {
		t.Errorf("a bot token is not tied to a user: %v", got)
	}
	deploy := agentNamed(res, "Deploy Bot")
	if deploy == nil || deploy.Confidence != model.Presumed || mode(deploy, model.ModeSaaSBroad) != "admin.users:write" {
		t.Errorf("an admin scope makes an app an agent whatever its name: %+v", deploy)
	}
	if agentNamed(res, "Calendar Sync") != nil {
		t.Error("an app with a narrow scope and no agent name is not an agent")
	}
	if mode(notes, model.ModeSaaSReach) != "users" || notes.Tool != "slack" || notes.ID != model.AgentID("acme", "", "slack", "", AgentKey(slackAccount, "A1")) {
		t.Errorf("%+v", notes)
	}
	if len(imp.RulesNotEvaluated) != 1 || imp.RulesNotEvaluated[0].Rule != "MS-082" {
		t.Errorf("not evaluated: %+v", imp.RulesNotEvaluated)
	}
}

func TestSlackCSVSeparatorsAndBlankScopes(t *testing.T) {
	for _, cell := range []string{"chat:write channels:history", "chat:write,channels:history", "chat:write;channels:history", "chat:write\nchannels:history"} {
		imp, _ := mustRead(t, Slack, slackAccount, file(SlackApps, "App ID,App name,Scopes\nA1,Notes Copilot,\""+cell+"\"\n"))
		if len(imp.Rows.SlackApps[0].Scopes) != 2 {
			t.Errorf("%q: %+v", cell, imp.Rows.SlackApps[0].Scopes)
		}
	}
	imp, _ := mustRead(t, Slack, slackAccount, file(SlackApps, "App ID,App name,Scopes\nA1,Notes Copilot,\n"))
	res := recordsOf(t, imp)
	if got := permsOf(res, agentNamed(res, "Notes Copilot")); len(got) != 1 || !strings.HasSuffix(got[0], ":unreadable") {
		t.Errorf("a blank scope list is unknown, never no access: %v", got)
	}
	_, _, err := readFor(Slack, slackAccount, file(SlackApps, "Application,Grants\nx,y\n"))
	refusedWith(t, err, "no column or member for appId")
	refusedWith(t, err, `"Application"`)
}
