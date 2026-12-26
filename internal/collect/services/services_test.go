package services_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/services"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const fixture = "../../../testdata/fixtures/services/v1"

const (
	unitPath    = "/home/fixture/.config/systemd/user/x.service"
	plistPath   = "/Users/fixture/Library/LaunchAgents/x.plist"
	composePath = "/Users/fixture/shop/compose.yml"
)

func run(t *testing.T, name string) collect.Result {
	t.Helper()
	ins := collecttest.Fixture(t, fixture, nil)
	res := collect.Run(services.Collector{}, collecttest.Of(t, fixture, ins, name))
	collecttest.Check(t, res.Records, res.Notes)
	return res
}

func runBytes(t *testing.T, kind, body string) collect.Result {
	t.Helper()
	spec := collecttest.Spec{Path: unitPath, Kind: kind, Scope: "user", User: "fixture"}
	switch kind {
	case services.KindLaunchd:
		spec.Path = plistPath
	case services.KindCompose:
		spec.Path, spec.Scope, spec.Project = composePath, "project", "/Users/fixture/shop"
	}
	res := collect.Run(services.Collector{}, collecttest.Input(t, spec, []byte(body)))
	collecttest.Check(t, res.Records, res.Notes)
	seen := map[model.ID]bool{}
	for _, r := range res.Records {
		if seen[r.RecordID()] {
			t.Errorf("record %s twice", r.RecordID())
		}
		seen[r.RecordID()] = true
	}
	return res
}

func unit(t *testing.T, exec string) collect.Result {
	t.Helper()
	return runBytes(t, services.KindSystemd, "[Service]\n"+exec+"\n")
}

func agents(res collect.Result) []*model.Agent {
	return collecttest.Kinds[*model.Agent](res.Records)
}

func tools(res collect.Result) string {
	var out []string
	for _, a := range agents(res) {
		out = append(out, a.Tool)
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

func creds(res collect.Result, a *model.Agent) map[string]model.Place {
	out := map[string]model.Place{}
	for _, c := range collecttest.Kinds[*model.Credential](res.Records) {
		if a == nil || c.Agent == a.ID {
			out[c.KeyName.Raw()] = c.Place
		}
	}
	return out
}

func modes(a *model.Agent) map[string]string {
	out := map[string]string{}
	for k, v := range a.Modes {
		k, _, _ = strings.Cut(k, "@")
		out[k] = v.Raw()
	}
	return out
}

func noted(res collect.Result, reason string) bool {
	return slices.ContainsFunc(res.Notes, func(n model.Note) bool { return n.Reason == reason })
}

func source(t *testing.T, res collect.Result) *model.Source {
	t.Helper()
	ss := collecttest.Kinds[*model.Source](res.Records)
	if len(ss) != 1 {
		t.Fatalf("%d sources, want 1", len(ss))
	}
	return ss[0]
}

func one(t *testing.T, res collect.Result) *model.Agent {
	t.Helper()
	as := agents(res)
	if len(as) != 1 {
		t.Fatalf("%d agents (%s), want 1", len(as), tools(res))
	}
	return as[0]
}

func wantMap[V comparable](t *testing.T, what string, got, want map[string]V) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: %v, want %v", what, got, want)
		return
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %v, want %v", what, got, want)
			return
		}
	}
}

func TestSystemdUserUnit(t *testing.T) {
	res := run(t, "triage.service")
	a := one(t, res)
	if a.Tool != "claude-code" || a.AgentKind != model.LocalAssistant || a.OSUser.Raw() != "fixture" ||
		a.Name.Raw() != "triage" || a.SeenRunning || a.Confidence != model.Declared || len(a.Contexts) != 1 {
		t.Errorf("agent %+v", a)
	}
	wantMap(t, "modes", modes(a), map[string]string{"user.permission_mode": "bypassPermissions"})
	wantMap(t, "credentials", creds(res, a), map[string]model.Place{
		"ANTHROPIC_API_KEY": model.PlaceEnvLiteral, "GH_TOKEN": model.PlaceEnvReference})
	for _, c := range collecttest.Kinds[*model.Credential](res.Records) {
		if c.KeyName.Raw() == "ANTHROPIC_API_KEY" && (c.Fingerprint != "1a2b3c4d5e6f" || c.LengthClass != "l128") {
			t.Errorf("fingerprint %q %q", c.Fingerprint, c.LengthClass)
		}
	}
	if !noted(res, collect.ReasonLimits) {
		t.Error("the environment file is not read, and nothing says so")
	}
	if s := source(t, res); s.Format != "systemd" || s.Parse != model.ParseOK {
		t.Errorf("source %s %s", s.Format, s.Parse)
	}
}

func TestSystemUnitRunsAsUser(t *testing.T) {
	a := one(t, run(t, "openhands.service"))
	if a.Tool != "openhands" || a.AgentKind != model.LocalAssistant || a.OSUser.Raw() != "svc" {
		t.Errorf("agent %s %s %s", a.Tool, a.AgentKind, a.OSUser.Raw())
	}
	spec := collecttest.Spec{Path: "/etc/systemd/system/x.service", Kind: services.KindSystemd, Scope: "system"}
	res := collect.Run(services.Collector{}, collecttest.Input(t, spec, []byte("[Service]\nExecStart=/usr/bin/claude\n")))
	if a := one(t, res); a.OSUser.Raw() != "root" {
		t.Errorf("a system unit with no User= runs as root, got %q", a.OSUser.Raw())
	}
}

func TestUnrelatedUnit(t *testing.T) {
	res := run(t, "postgres.service")
	if len(res.Records) != 1 || len(res.Notes) != 0 {
		t.Fatalf("records %d notes %v, want only the source", len(res.Records), res.Notes)
	}
	source(t, res)
}

func TestLaunchd(t *testing.T) {
	res := run(t, "watch.plist")
	a := one(t, res)
	if a.Tool != "codex" || a.Name.Raw() != "com.fixture.watch" || a.OSUser.Raw() != "fixture" {
		t.Errorf("agent %s %s %s", a.Tool, a.Name.Raw(), a.OSUser.Raw())
	}
	wantMap(t, "modes", modes(a), map[string]string{
		"user.approval_policy": "never", "user.sandbox_mode": "danger-full-access"})
	wantMap(t, "credentials", creds(res, a), map[string]model.Place{"OPENAI_API_KEY": model.PlaceEnvLiteral})
	if s := source(t, res); s.Format != "plist" || s.Parse != model.ParseOK {
		t.Errorf("source %s %s", s.Format, s.Parse)
	}
}

func TestCompose(t *testing.T) {
	res := run(t, "compose.yml")
	byName := map[string]*model.Agent{}
	for _, a := range agents(res) {
		byName[a.Name.Raw()] = a
	}
	claw, coder := byName["assistant"], byName["coder"]
	if len(byName) != 2 || claw == nil || coder == nil {
		t.Fatalf("agents %s", tools(res))
	}
	if claw.Tool != "openclaw" || coder.Tool != "codex" || claw.ID == coder.ID {
		t.Errorf("tools %s %s", claw.Tool, coder.Tool)
	}
	wantMap(t, "assistant", creds(res, claw), map[string]model.Place{
		"OPENROUTER_API_KEY": model.PlaceEnvLiteral, "GATEWAY_TOKEN": model.PlaceEnvReference})
	wantMap(t, "coder", creds(res, coder), map[string]model.Place{
		"OPENAI_API_KEY": model.PlaceEnvReference, "GH_TOKEN": model.PlaceEnvReference})
	if _, ok := creds(res, nil)["POSTGRES_PASSWORD"]; ok {
		t.Error("the database's password is not an agent's")
	}
	wantMap(t, "modes", modes(coder), map[string]string{"project.permission_mode": "yolo",
		"project.approval_policy": "never", "project.sandbox_mode": "danger-full-access"})
	for _, c := range collecttest.Kinds[*model.Context](res.Records) {
		if c.Project.Raw() != "~fixture/shop" {
			t.Errorf("context project %q", c.Project.Raw())
		}
	}
	if !noted(res, collect.ReasonLimits) {
		t.Error("the environment file is not read, and nothing says so")
	}
}

func TestCommandForms(t *testing.T) {
	for exec, want := range map[string]string{
		"ExecStart=claude":                                                      "claude-code",
		"ExecStart=/usr/local/bin/CLAUDE -p hi":                                 "claude-code",
		"ExecStart=-/usr/bin/claude":                                            "claude-code",
		"ExecStart=+!/usr/bin/claude":                                           "claude-code",
		"ExecStart=@/usr/bin/claude helper":                                     "claude-code",
		"ExecStartPre=/usr/bin/goose run":                                       "goose",
		"ExecStart=/usr/bin/env A=1 codex":                                      "codex",
		"ExecStart=/usr/bin/sudo -u bot claude":                                 "claude-code",
		"ExecStart=/usr/bin/nice -n 10 /usr/bin/aider":                          "aider",
		"ExecStart=/bin/sh -c 'cd /srv && claude -p hi'":                        "claude-code",
		`ExecStart=/bin/bash -lc "exec aider --yes"`:                            "aider",
		"ExecStart=/usr/bin/npx -y @google/gemini-cli":                          "gemini",
		"ExecStart=/usr/bin/npx --package=@openai/codex x":                      "codex",
		"ExecStart=/usr/bin/pnpm dlx opencode-ai@latest":                        "opencode",
		"ExecStart=/usr/bin/uvx --from aider-chat aider":                        "aider",
		"ExecStart=/usr/bin/pipx run aider-chat==0.80":                          "aider",
		"ExecStart=/usr/bin/python3 -m aider":                                   "aider",
		"ExecStart=node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js": "claude-code",
		"ExecStart=/usr/bin/podman run ghcr.io/block/goose@sha256:0123":         "goose",
		"ExecStart=docker run node:22 npx -y @openai/codex":                     "codex",
		"ExecStart=/usr/bin/flock /tmp/l claude":                                "claude-code",
		"ExecStart=/usr/bin/true ; /usr/bin/claude":                             "claude-code",
		"ExecStart=/usr/bin/claude\nExecStart=/usr/bin/codex":                   "claude-code,codex",
		"ExecStart=/usr/bin/claude\nExecStart=":                                 "claude-code",
		"ExecStart=/usr/bin/echo claude":                                        "",
		"ExecStart=/usr/bin/foo --provider gemini":                              "",
		"ExecStart=docker run --name claude postgres":                           "",
		"ExecStart=/usr/bin/npx -y prettier claude":                             "",
		"Description=claude":                                                    "",
		";ExecStart=claude":                                                     "",
	} {
		if got := tools(unit(t, exec)); got != want {
			t.Errorf("%q: %q, want %q", exec, got, want)
		}
	}
}

func TestBypassFlags(t *testing.T) {
	for cmd, want := range map[string]map[string]string{
		"claude --permission-mode acceptEdits":                         {"user.permission_mode": "acceptEdits"},
		"claude --permission-mode=plan":                                {"user.permission_mode": "plan"},
		"claude --permission-mode plan --dangerously-skip-permissions": {"user.permission_mode": "bypassPermissions"},
		"gemini --yolo":                    {"user.permission_mode": "yolo"},
		"gemini --approval-mode=yolo":      {"user.permission_mode": "yolo"},
		"codex -s read-only -a on-request": {"user.sandbox_mode": "read-only", "user.approval_policy": "on-request"},
		"codex --sandbox=workspace-write --ask-for-approval never": {
			"user.sandbox_mode": "workspace-write", "user.approval_policy": "never"},
		"claude -s x -a y":                   {},
		"sh -c 'claude -p hi; other --yolo'": {},
	} {
		got := modes(one(t, unit(t, "ExecStart="+cmd)))
		wantMap(t, cmd, got, want)
	}
}

func TestSecretInCommand(t *testing.T) {
	res := unit(t, "ExecStart=claude --token MUSTER-REDACTED-l64-123456123456 --permission-mode MUSTER-REDACTED-l8-none")
	a := one(t, res)
	places := collecttest.Kinds[*model.Credential](res.Records)
	if len(places) != 1 || places[0].Place != model.PlaceConfigLiteral {
		t.Fatalf("credentials %v", creds(res, a))
	}
	for _, v := range a.Modes {
		if strings.Contains(v.Raw(), "MUSTER-REDACTED") {
			t.Error("a secret went into the modes")
		}
	}
}

func TestSecretElsewhereInTheUnit(t *testing.T) {
	res := unit(t, "ExecStart=claude\nSetCredential=key:MUSTER-REDACTED-l64-123456123456")
	wantMap(t, "credentials", creds(res, one(t, res)), map[string]model.Place{"SetCredential": model.PlaceConfigLiteral})
}

func TestVariableProgram(t *testing.T) {
	res := unit(t, "ExecStart=${AGENT_BIN} run")
	if tools(res) != "" || !noted(res, collect.ReasonUnknownValue) {
		t.Errorf("agents %q notes %v", tools(res), res.Notes)
	}
}

func plist(body string) string {
	return `<?xml version="1.0"?><plist version="1.0">` + body + `</plist>`
}

func TestPlistForms(t *testing.T) {
	for name, c := range map[string]struct {
		body, tools string
		reason      string
	}{
		"program key": {`<dict><key>Program</key><string>/usr/bin/claude</string>` +
			`<key>ProgramArguments</key><array><string>helper</string></array></dict>`, "claude-code", ""},
		"arguments as a string": {`<dict><key>ProgramArguments</key><string>/usr/bin/claude -p hi</string></dict>`,
			"claude-code", collect.ReasonShape},
		"argument in a map": {`<dict><key>ProgramArguments</key><array><dict><key>a</key><string>claude</string></dict></array></dict>`,
			"claude-code", collect.ReasonShape},
		"a repeated key": {`<dict><key>ProgramArguments</key><array><string>claude</string></array>` +
			`<key>ProgramArguments</key><array><string>true</string></array></dict>`, "claude-code", ""},
		"top is not a map": {`<array><string>claude</string></array>`, "", collect.ReasonShape},
		"not a plist":      {`<dict><key>a</key>`, "", "syntax"},
		"an entity":        {`<dict><key>Program</key><string>&x;</string></dict>`, "", "syntax"},
	} {
		res := runBytes(t, services.KindLaunchd, plist(c.body))
		if got := tools(res); got != c.tools {
			t.Errorf("%s: agents %q, want %q", name, got, c.tools)
		}
		if c.reason != "" && !noted(res, c.reason) {
			t.Errorf("%s: no %s note: %v", name, c.reason, res.Notes)
		}
		source(t, res)
	}
}

func TestPlistDaemonUser(t *testing.T) {
	spec := collecttest.Spec{Path: "/Library/LaunchDaemons/x.plist", Kind: services.KindLaunchd, Scope: "system"}
	for body, want := range map[string]string{
		`<dict><key>Program</key><string>claude</string></dict>`:                                        "root",
		`<dict><key>Program</key><string>claude</string><key>UserName</key><string>svc</string></dict>`: "svc",
	} {
		res := collect.Run(services.Collector{}, collecttest.Input(t, spec, []byte(plist(body))))
		if a := one(t, res); a.OSUser.Raw() != want {
			t.Errorf("user %q, want %q", a.OSUser.Raw(), want)
		}
	}
}

func TestBinaryPlist(t *testing.T) {
	res := runBytes(t, services.KindLaunchd, "bplist00\xd1\x01\x02claude")
	if tools(res) != "" || !noted(res, "binary") || source(t, res).Parse != model.ParseRefused {
		t.Errorf("notes %v", res.Notes)
	}
}

func TestComposeForms(t *testing.T) {
	for name, c := range map[string]struct {
		body, tools string
		reason      string
	}{
		"default image":       {"services:\n  a:\n    image: ${IMG:-ghcr.io/openclaw/openclaw}\n", "openclaw", ""},
		"default with a dash": {"services:\n  a:\n    image: ${IMG-flowiseai/flowise}:1\n", "flowise", ""},
		"variable image":      {"services:\n  a:\n    image: ${IMG}\n", "", collect.ReasonUnknownValue},
		"docker hub prefix":   {"services:\n  a:\n    image: docker.io/paulgauthier/aider:v1\n", "aider", ""},
		"another registry":    {"services:\n  a:\n    image: evil.example/paulgauthier/aider\n", "", ""},
		"a longer name":       {"services:\n  a:\n    image: ghcr.io/openclaw/openclaw-docs\n", "", ""},
		"image as a list":     {"services:\n  a:\n    image: [ghcr.io/openclaw/openclaw]\n", "openclaw", collect.ReasonShape},
		"command as a map":    {"services:\n  a:\n    command: {run: claude}\n", "claude-code", collect.ReasonShape},
		"command as a string": {"services:\n  a:\n    command: claude -p hi\n", "claude-code", ""},
		"entrypoint":          {"services:\n  a:\n    entrypoint: [claude]\n    command: [-p, hi]\n", "claude-code", ""},
		"shell command":       {"services:\n  a:\n    entrypoint: [sh, -c]\n    command: ['cd /x && codex']\n", "codex", ""},
		"services as a list":  {"services:\n  - image: ghcr.io/openclaw/openclaw\n", "openclaw", collect.ReasonShape},
		"service as a string": {"services:\n  a: ghcr.io/openclaw/openclaw\n", "", collect.ReasonShape},
		"services repeated":   {"services:\n  a:\n    image: flowiseai/flowise\nservices:\n  b:\n    image: nginx\n", "flowise", ""},
		"extends":             {"services:\n  a:\n    extends: {file: base.yml, service: agent}\n", "", collect.ReasonLimits},
		"include":             {"include: [other.yml]\nservices: {}\n", "", collect.ReasonLimits},
		"top is a list":       {"- image: flowiseai/flowise\n", "", collect.ReasonShape},
		"not yaml":            {"services: [", "", "syntax"},
	} {
		res := runBytes(t, services.KindCompose, c.body)
		if got := tools(res); got != c.tools {
			t.Errorf("%s: agents %q, want %q", name, got, c.tools)
		}
		if c.reason != "" && !noted(res, c.reason) {
			t.Errorf("%s: no %s note: %v", name, c.reason, res.Notes)
		}
		source(t, res)
	}
}

func TestFrameworkImage(t *testing.T) {
	a := one(t, runBytes(t, services.KindCompose, "services:\n  a:\n    image: flowiseai/flowise\n"))
	if a.AgentKind != model.FrameworkApp {
		t.Errorf("kind %s", a.AgentKind)
	}
}

func TestComposeSecretsOfOneService(t *testing.T) {
	ph := "MUSTER-REDACTED-l64-123456123456"
	res := runBytes(t, services.KindCompose, "services:\n  a:\n    image: flowiseai/flowise\n"+
		"    labels:\n      note: "+ph+"\n    healthcheck:\n      test: [CMD, "+ph+"]\n"+
		"    environment:\n      "+ph+": x\n  db:\n    labels:\n      other: "+ph+"\n")
	got := creds(res, one(t, res))
	wantMap(t, "credentials", got, map[string]model.Place{"note": model.PlaceConfigLiteral,
		"1": model.PlaceConfigLiteral, "key in environment": model.PlaceConfigLiteral})
}

func TestComposeEnvironmentWrongKinds(t *testing.T) {
	for _, env := range []string{"environment: A_TOKEN=abc", "environment:\n      - {A_TOKEN: abc}"} {
		res := runBytes(t, services.KindCompose, "services:\n  a:\n    image: flowiseai/flowise\n    "+env+"\n")
		if !noted(res, collect.ReasonShape) {
			t.Errorf("%q: no shape note", env)
		}
		if _, ok := creds(res, one(t, res))["A_TOKEN"]; !ok {
			t.Errorf("%q: the token was dropped", env)
		}
	}
}

func TestCaps(t *testing.T) {
	var b strings.Builder
	b.WriteString("services:\n")
	for i := range 130 {
		b.WriteString("  s" + strconv.Itoa(i) + ":\n    image: flowiseai/flowise\n")
	}
	res := runBytes(t, services.KindCompose, b.String())
	if n := len(agents(res)); n != 100 {
		t.Errorf("%d agents, want 100", n)
	}
	if !counted(res, "agents", "30") {
		t.Errorf("notes %v", res.Notes)
	}
	b.Reset()
	for i := range 520 {
		b.WriteString("Environment=A" + strconv.Itoa(i) + "_TOKEN=abcd\n")
	}
	res = unit(t, "ExecStart=claude\n"+b.String())
	if n := len(creds(res, nil)); n != 500 {
		t.Errorf("%d credentials, want 500", n)
	}
	if !counted(res, "variables", "20") {
		t.Errorf("notes %v", res.Notes)
	}
	res = unit(t, strings.Repeat("ExecStart=/bin/true\n", 5100)+"ExecStart=claude")
	if !counted(res, "commands", "101") {
		t.Errorf("notes %v", res.Notes)
	}
	res = unit(t, "ExecStart=claude\n#"+strings.Repeat("x", 3<<20))
	if !noted(res, "too-large") || source(t, res).Parse != model.ParseRefused {
		t.Errorf("notes %v", res.Notes)
	}
}

func counted(res collect.Result, reason, count string) bool {
	return slices.ContainsFunc(res.Notes, func(n model.Note) bool {
		return n.Rule == "MS-900" && n.Reason == reason && strings.HasPrefix(n.Message.Raw(), count+" ")
	})
}

func TestClaims(t *testing.T) {
	for kind, want := range map[string]bool{services.KindSystemd: true, services.KindLaunchd: true,
		services.KindCompose: true, "cursor/mcp": false} {
		if got := (services.Collector{}).Claims(collect.File{Kind: kind}); got != want {
			t.Errorf("%s: %v", kind, got)
		}
	}
}

func TestHiddenByForm(t *testing.T) {
	spec := collecttest.Spec{Path: "/etc/systemd/system/x.service", Kind: services.KindSystemd, Scope: "system"}
	for name, body := range map[string]string{
		"an empty User= resets":    "[Service]\nUser=nobody\nUser=\nExecStart=claude\n",
		"User= in another section": "[Service]\nExecStart=claude\n[X-Other]\nUser=nobody\n",
	} {
		res := collect.Run(services.Collector{}, collecttest.Input(t, spec, []byte(body)))
		if got := one(t, res).OSUser.Raw(); got != "root" {
			t.Errorf("%s: user %q, want root", name, got)
		}
	}
	res := runBytes(t, services.KindCompose, "services:\n  a:\n    image: ghcr.io/openclaw/openclaw:${TAG:?set it}\n")
	if tools(res) != "openclaw" {
		t.Errorf("a required tag: %q", tools(res))
	}
	res = runBytes(t, services.KindCompose, "services:\n  a:\n    image: ghcr.io/openclaw/${NAME}\n")
	if !noted(res, collect.ReasonUnknownValue) {
		t.Errorf("a variable inside an image: %v", res.Notes)
	}
	if got := tools(unit(t, "ExecStart=/usr/bin/sudo -u node claude")); got != "claude-code" {
		t.Errorf("a user called node: %q", got)
	}
	if got := tools(unit(t, "ExecStart=/usr/bin/npx -c 'claude -p hi'")); got != "claude-code" {
		t.Errorf("npx -c: %q", got)
	}
	if res = unit(t, "ExecStart=/usr/bin/env ${BIN}"); !noted(res, collect.ReasonUnknownValue) {
		t.Errorf("a variable behind env: %v", res.Notes)
	}
	ph := "MUSTER-REDACTED-l64-123456123456"
	res = unit(t, "ExecStart=claude\nEnvironment="+ph+"\nEnvironment="+ph+"=x")
	if cs := collecttest.Kinds[*model.Credential](res.Records); len(cs) != 2 {
		t.Errorf("secrets with no variable name: %v", creds(res, nil))
	}
}

func TestRiskierModeWins(t *testing.T) {
	res := unit(t, "ExecStart=claude --permission-mode acceptEdits\nExecStartPost=claude --permission-mode plan")
	wantMap(t, "modes", modes(one(t, res)), map[string]string{"user.permission_mode": "acceptEdits"})
}

func TestMoreCaps(t *testing.T) {
	ph := "MUSTER-REDACTED-l64-123456123456"
	res := unit(t, "ExecStart=claude\n"+strings.Repeat("SetCredential="+ph+"\n", 520))
	if n := len(creds(res, nil)); n != 1 { // one name, 500 places
		t.Errorf("%d names", n)
	}
	if n := len(collecttest.Kinds[*model.Credential](res.Records)); n != 500 {
		t.Errorf("%d credentials, want 500", n)
	}
	if !counted(res, "secrets", "20") {
		t.Errorf("notes %v", res.Notes)
	}
	items := strings.Repeat("<string>"+ph+"</string>", 503)
	res = runBytes(t, services.KindLaunchd, plist(`<dict><key>Program</key><string>claude</string><key>a</key><array>`+
		items+`</array></dict>`))
	if !counted(res, "secrets", "3") {
		t.Errorf("notes %v", res.Notes)
	}
	res = unit(t, `ExecStart=sh -c "sh -c 'sh -c \"sh -c claude\"'"`)
	if !counted(res, "shells", "1") {
		t.Errorf("notes %v", res.Notes)
	}
	res = unit(t, "ExecStart=env "+strings.Repeat("docker ", 20))
	if !counted(res, "words", "16") {
		t.Errorf("notes %v", res.Notes)
	}
	deep := strings.Repeat("<array>", 40) + strings.Repeat("</array>", 40)
	res = runBytes(t, services.KindLaunchd, plist(deep))
	if !noted(res, "depth") || source(t, res).Parse != model.ParseRefused {
		t.Errorf("notes %v", res.Notes)
	}
	res = runBytes(t, services.KindLaunchd, plist("<array>"+strings.Repeat("<true/>", 100_001)+"</array>"))
	if !noted(res, "budget") || source(t, res).Parse != model.ParseRefused {
		t.Errorf("notes %v", res.Notes)
	}
	spec := collecttest.Spec{Path: "/Library/LaunchDaemons/x.plist", Kind: services.KindLaunchd, Scope: "system"}
	res = collect.Run(services.Collector{}, collecttest.Input(t, spec, []byte(plist(`<dict><key>Program</key>`+
		`<string>claude</string><key>Label</key><integer>1</integer><key>UserName</key><array/></dict>`))))
	if n := len(res.Notes); n != 2 || !noted(res, collect.ReasonShape) {
		t.Errorf("notes %v", res.Notes)
	}
}

func TestUnknownModeAndLongCommand(t *testing.T) {
	res := unit(t, "ExecStart=claude --permission-mode whatever")
	if len(one(t, res).Modes) != 0 || !noted(res, collect.ReasonUnknownValue) {
		t.Errorf("notes %v", res.Notes)
	}
	res = unit(t, "ExecStart=claude"+strings.Repeat(" a", 600))
	if !counted(res, "words", "101") {
		t.Errorf("notes %v", res.Notes)
	}
}

func TestPlistNothingDropped(t *testing.T) {
	res := runBytes(t, services.KindLaunchd, plist(`<dict><key>ProgramArguments</key><array><string>true</string></array>`+
		`<key>ProgramArguments</key><array><string>claude</string></array>`+
		`<key>EnvironmentVariables</key><dict><key>A_TOKEN</key><array><string>abc</string></array></dict></dict>`))
	a := one(t, res)
	wantMap(t, "credentials", creds(res, a), map[string]model.Place{"A_TOKEN": model.PlaceEnvLiteral})
}
