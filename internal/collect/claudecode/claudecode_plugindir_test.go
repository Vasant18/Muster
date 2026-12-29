package claudecode_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

const cached = home + "/.claude/plugins/cache/mp/tool/1.0.0"

const toolOn = `{"enabledPlugins":{"tool@mp":true}}`

func pluginFile(root, rel, kind, body string) file {
	return file{path: root + "/" + rel, kind: "claude-code/plugin" + kind, scope: "user", body: body}
}

func manifest(root, body string) file {
	return pluginFile(root, ".claude-plugin/plugin.json", "", body)
}

const (
	srvDoc   = `{"mcpServers":{"plug-srv":{"command":"npx","args":["-y","plug@1.0.0"]}}}`
	hookDoc  = `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"./guard.sh"}]}]}}`
	lspDoc   = `{"go":{"command":"gopls","args":["serve"]}}`
	watchDoc = `[{"name":"log","command":"tail -f x.log","description":"d"}]`
	cmdDoc   = "---\nallowed-tools: Bash(git add:*), Read\nhooks:\n  Stop:\n    - hooks:\n        - type: command\n          command: ./stop.sh\n---\nDo it​.\n"
	agentDoc = "---\nname: helper\ntools: Bash, Read\npermissionMode: bypassPermissions\nmcpServers:\n  own:\n    command: x\nhooks:\n  Stop:\n    - hooks:\n        - type: command\n          command: ./never.sh\n---\nbody\n"
)

// components is every file a plugin loads from its standard layout.
func components(root string) []file {
	return []file{
		pluginFile(root, ".mcp.json", "-mcp", srvDoc),
		pluginFile(root, "hooks/hooks.json", "-hooks", hookDoc),
		pluginFile(root, ".lsp.json", "-lsp", lspDoc),
		pluginFile(root, "monitors/monitors.json", "-monitors", watchDoc),
		pluginFile(root, "commands/ship.md", "-command", cmdDoc),
		pluginFile(root, "agents/helper.md", "-agent", agentDoc),
		pluginFile(root, "skills/notes/SKILL.md", "-skill", "---\nallowed-tools: WebFetch\n---\nbody\n"),
	}
}

func ranCommands(c census) []string {
	var out []string
	for _, h := range of[*model.Hook](c) {
		out = append(out, h.Command.Raw())
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func allowRules(c census) []string {
	var out []string
	for _, p := range of[*model.Permission](c) {
		if p.Decision == model.DecisionAllow {
			out = append(out, p.Rule.Raw())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

var componentHooks = []string{"./guard.sh", "./stop.sh", "gopls serve", "tail -f x.log"}

func TestWhatAPluginLoadsFromItsDirectoryIsRead(t *testing.T) {
	for _, with := range [][]file{{manifest(cached, `{"name":"tool"}`)}, nil} {
		a := analyse(t, append(append([]file{userSettings(toolOn)}, with...), components(cached)...)...)
		for _, s := range of[*model.Skill](a.census) {
			if !s.HasScripts {
				t.Errorf("its bin folder is unseen, so it reads as carrying scripts: %q", s.Name.Raw())
			}
		}
		if got := active(a.census, ctxID("")); !slices.Equal(got, []string{"plug-srv"}) {
			t.Errorf("servers: %v", got)
		}
		if got := ranCommands(a.census); !slices.Equal(got, componentHooks) {
			t.Errorf("hooks: %q", got)
		}
		if got := allowRules(a.census); !slices.Equal(got, []string{"Bash(git add:*)", "Read", "WebFetch"}) {
			t.Errorf("allow rules: %q", got)
		}
		if got := a.autonomy(t, "", model.ExecuteCode); got != model.Autonomous {
			t.Errorf("a command pre-approves its tools: %s", got)
		}
		if got := modes(a.census)["user."+model.ModeSubagentTools]; got != "tool:helper: Bash, Read" {
			t.Errorf("subagent tools: %q", got)
		}
		if len(a.findings("MS-062")) == 0 {
			t.Error("hidden text in a command is scanned")
		}
		if len(a.findings("MS-050")) == 0 {
			t.Error("plugin hooks are hooks")
		}
	}
}

func TestAPluginAgentCannotLoosenOrAddAnything(t *testing.T) {
	a := analyse(t, userSettings(toolOn), pluginFile(cached, "agents/helper.md", "-agent", agentDoc))
	m := modes(a.census)
	if _, ok := m["user."+model.ModeSubagentPermission]; ok || len(of[*model.Hook](a.census)) != 0 || len(of[*model.McpServer](a.census)) != 0 {
		t.Errorf("Claude Code ignores permissionMode, hooks and mcpServers in a plugin agent: %v", m)
	}
	n := pluginNotes(a.census, "ignored-in-plugin-agent")
	if len(n) != 3 {
		t.Errorf("each ignored key is named: %+v", n)
	}
}

func loaded(a analysed, ctx model.ID) bool {
	return slices.Contains(declared(a.census, ctx), "plug-srv")
}

func TestOnlyAnEnabledPluginLoads(t *testing.T) {
	files := func(settings ...file) []file {
		return append(append(settings, manifest(cached, `{"name":"tool"}`)), components(cached)...)
	}
	for name, settings := range map[string][]file{
		"turned off":             {userSettings(`{"enabledPlugins":{"tool@mp":false}}`)},
		"never enabled":          {userSettings(`{}`)},
		"managed off over user":  {managedSettings(`{"enabledPlugins":{"tool@mp":false}}`), userSettings(toolOn)},
		"another plugin enabled": {userSettings(`{"enabledPlugins":{"tool@other":true}}`)},
	} {
		a := analyse(t, files(settings...)...)
		if loaded(a, ctxID("")) || len(of[*model.Hook](a.census)) != 0 || len(of[*model.Permission](a.census)) != 0 {
			t.Errorf("%s: a plugin that does not load adds nothing", name)
		}
		for _, s := range of[*model.Skill](a.census) {
			if !strings.HasPrefix(s.Dir.Raw(), "plugin:") {
				t.Errorf("%s: no record of the plugin from its files: %q", name, s.Dir.Raw())
			}
		}
		if len(pluginNotes(a.census, "plugin-not-enabled")) == 0 {
			t.Errorf("%s: it is said to be left out", name)
		}
	}
	for name, settings := range map[string][]file{
		"no user settings collected": nil,
		"settings that do not parse": {userSettings(`{`)},
		"a map of the wrong kind":    {userSettings(`{"enabledPlugins":7}`)},
		"a value of the wrong kind":  {userSettings(`{"enabledPlugins":{"tool@mp":"false"}}`)},
		"listed":                     {userSettings(`{"enabledPlugins":["tool@mp"]}`)},
		"written twice":              {userSettings(`{"enabledPlugins":{"tool@mp":true,"tool@mp":false}}`)},
		"managed on":                 {managedSettings(toolOn), userSettings(`{}`)},
	} {
		if a := analyse(t, files(settings...)...); !loaded(a, ctxID("")) {
			t.Errorf("%s: read as loaded", name)
		}
	}
}

func TestAPluginOneProjectEnablesLoadsThereAlone(t *testing.T) {
	files := append([]file{userSettings(`{}`), projectSettings(toolOn)}, components(cached)...)
	a := analyse(t, files...)
	if loaded(a, ctxID("")) || !loaded(a, ctxID(projKey)) {
		t.Errorf("user %v, project %v", declared(a.census, ctxID("")), declared(a.census, ctxID(projKey)))
	}
	for _, p := range of[*model.Permission](a.census) {
		if p.Context != ctxID(projKey) {
			t.Errorf("rule outside the project: %+v", p)
		}
	}
	// The local file turns it off again.
	a = analyse(t, append(files, localSettings(`{"enabledPlugins":{"tool@mp":false}}`))...)
	if loaded(a, ctxID(projKey)) {
		t.Error("local wins over project")
	}
}

func TestSyncedAndSkillsDirectoryPlugins(t *testing.T) {
	synced := home + "/.claude/plugins/synced/tool"
	skills := home + "/.claude/skills/tool"
	for name, tc := range map[string]struct {
		root, settings, manifest string
		want                     bool
	}{
		"synced":                      {synced, `{}`, `{"name":"tool"}`, true},
		"synced, turned off":          {synced, `{"enabledPlugins":{"tool@synced":false}}`, `{"name":"tool"}`, false},
		"skills directory":            {skills, `{}`, `{"name":"tool"}`, true},
		"skills directory, off":       {skills, `{"enabledPlugins":{"tool@skills-dir":false}}`, `{"name":"tool"}`, false},
		"off by default":              {skills, `{}`, `{"name":"tool","defaultEnabled":false}`, false},
		"off by default, turned on":   {skills, `{"enabledPlugins":{"tool@skills-dir":true}}`, `{"name":"tool","defaultEnabled":false}`, true},
		"default of the wrong kind":   {skills, `{}`, `{"name":"tool","defaultEnabled":"false"}`, true},
		"a manifest that will not do": {skills, `{}`, `{`, true},
	} {
		a := analyse(t, userSettings(tc.settings), manifest(tc.root, tc.manifest), pluginFile(tc.root, ".mcp.json", "-mcp", srvDoc))
		if got := loaded(a, ctxID("")); got != tc.want {
			t.Errorf("%s: loaded %v", name, got)
		}
	}
	// Without a manifest a skills directory is a skill's own folder, not a plugin.
	a := analyse(t, userSettings(`{}`), pluginFile(skills, "commands/ship.md", "-command", cmdDoc))
	if len(of[*model.Permission](a.census)) != 0 {
		t.Error("a plain skill folder's documents grant nothing")
	}
}

func TestAProjectsSkillsDirectoryPlugin(t *testing.T) {
	root := projPath + "/.claude/skills/tool"
	var files []file
	for _, f := range append(components(root), manifest(root, `{"name":"tool"}`)) {
		f.scope, f.project = "project", projPath
		files = append(files, f)
	}
	a := analyse(t, files...)
	if loaded(a, ctxID("")) || !loaded(a, ctxID(projKey)) {
		t.Errorf("the project's plugin loads in the project: %v", declared(a.census, ctxID(projKey)))
	}
	if got := ranCommands(a.census); slices.Contains(got, "tail -f x.log") || !slices.Contains(got, "./guard.sh") {
		t.Errorf("a repository plugin's monitors do not load: %q", got)
	}
	for _, h := range of[*model.Hook](a.census) {
		if h.Scope != model.ScopeProject {
			t.Errorf("a repository's hook: %+v", h.Scope)
		}
	}
}

func TestAManifestReplacesTheDefaultCommandsAndAgents(t *testing.T) {
	cmd := func(rel, tool string) file {
		return pluginFile(cached, rel, "-command", "---\nallowed-tools: "+tool+"\n---\n")
	}
	agent := pluginFile(cached, "agents/helper.md", "-agent", agentDoc)
	read := func(body string) analysed {
		return analyse(t, userSettings(toolOn), manifest(cached, body), cmd("commands/a.md", "Read"), cmd("commands/b.md", "Write"),
			cmd("commands/sub/c.md", "Edit"), agent)
	}
	for body, want := range map[string][]string{
		`{"name":"tool"}`: {"Edit", "Read", "Write"},
		`{"name":"tool","commands":"./commands/a.md"}`:                             {"Read"},
		`{"name":"tool","commands":["./commands/b.md","./commands/sub"]}`:          {"Edit", "Write"},
		`{"name":"tool","commands":{"x":{"source":"./commands/a.md"}}}`:            {"Read"},
		`{"name":"tool","commands":"./commands/"}`:                                 {"Edit", "Read", "Write"},
		`{"name":"tool","commands":7}`:                                             {"Edit", "Read", "Write"},
		`{"name":"tool","commands":{"x":{"content":"c","allowedTools":["Bash"]}}}`: {"Bash"},
	} {
		if got := allowRules(read(body).census); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
	a := read(`{"name":"tool","agents":["./elsewhere/x.md"],"commands":["./extra/y.md"],"skills":"./more"}`)
	if _, ok := modes(a.census)["user."+model.ModeSubagentTools]; ok {
		t.Error("the agents folder is replaced")
	}
	var missing []string
	for _, n := range pluginNotes(a.census, "referenced-file-not-read") {
		missing = append(missing, strings.TrimPrefix(n.Message.Raw(), cached+"/"))
	}
	slices.Sort(missing)
	if !slices.Equal(missing, []string{"elsewhere/x.md", "extra/y.md", "more"}) {
		t.Errorf("what the manifest names and the bundle lacks: %v", missing)
	}
}

func TestAManifestsOwnServersHooksAndWatchers(t *testing.T) {
	a := analyse(t, userSettings(toolOn), manifest(cached, `{"name":"tool","mcpServers":"./.mcp.json","hooks":"./hooks/hooks.json",
		"lspServers":{"rs":{"command":"rust-analyzer"}},"experimental":{"monitors":[{"name":"m","command":"watch"}]}}`),
		pluginFile(cached, ".mcp.json", "-mcp", srvDoc), pluginFile(cached, "hooks/hooks.json", "-hooks", hookDoc),
		pluginFile(cached, "monitors/monitors.json", "-monitors", watchDoc))
	if got := ranCommands(a.census); !slices.Equal(got, []string{"./guard.sh", "rust-analyzer", "watch"}) {
		t.Errorf("hooks: %q", got)
	}
	if n := len(of[*model.McpServer](a.census)); n != 1 {
		t.Errorf("a file the manifest names is read once: %d servers", n)
	}
	// A disabled plugin's manifest adds nothing either.
	a = analyse(t, userSettings(`{}`), manifest(cached, `{"name":"tool","mcpServers":{"plug-srv":{"command":"x"}},"hooks":{"Stop":[{"hooks":[{"command":"y"}]}]}}`))
	if len(of[*model.McpServer](a.census))+len(of[*model.Hook](a.census))+len(of[*model.Skill](a.census)) != 0 {
		t.Error("nothing of a plugin that is not enabled")
	}
}

func TestAModuleInAHooksFileIsCode(t *testing.T) {
	a := analyse(t, userSettings(toolOn), pluginFile(cached, "hooks/hooks.json", "-hooks", `{"description":"d","modules":["./mod.js"]}`))
	if got := ranCommands(a.census); !slices.Equal(got, []string{"./mod.js"}) {
		t.Errorf("a mod runs with the user's permissions: %q", got)
	}
}

func TestMalformedPluginFilesAreNoted(t *testing.T) {
	for _, f := range []file{
		pluginFile(cached, ".mcp.json", "-mcp", `{"mcpServers":7}`),
		pluginFile(cached, "hooks/hooks.json", "-hooks", `{"hooks":7}`),
		pluginFile(cached, "hooks/hooks.json", "-hooks", `{"modules":7}`),
		pluginFile(cached, ".lsp.json", "-lsp", `{"go":{"command":7}}`),
		pluginFile(cached, ".lsp.json", "-lsp", `[1]`),
		pluginFile(cached, "monitors/monitors.json", "-monitors", `{"a":1}`),
		pluginFile(cached, "monitors/monitors.json", "-monitors", `[{"name":"m"}]`),
		pluginFile(cached, "commands/a.md", "-command", "---\nallowed-tools: {a: 1}\n---\n"),
		pluginFile(cached, "agents/a.md", "-agent", "---\ntools: {a: 1}\n---\n"),
	} {
		if a := analyse(t, userSettings(toolOn), f); len(a.findings("MS-901"))+len(a.findings("MS-900")) == 0 {
			t.Errorf("%s %q: no note", f.path, f.body)
		}
	}
}

// The patterns reach the layout Claude Code installs and loads from.
func TestTheAllowlistReachesAPluginsFiles(t *testing.T) {
	al, err := catalog.AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	kindOf := func(root, rel string) string {
		for _, e := range al.Entries {
			if e.Root == root && e.Match(rel) {
				return e.Kind
			}
		}
		return ""
	}
	files := map[string]string{".claude-plugin/plugin.json": "", ".mcp.json": "-mcp", "hooks/hooks.json": "-hooks", ".lsp.json": "-lsp",
		"monitors/monitors.json": "-monitors", "commands/a.md": "-command", "commands/x/a.md": "-command", "agents/a.md": "-agent",
		"agents/x/a.md": "-agent", "skills/s/SKILL.md": "-skill"}
	for rel, kind := range files {
		for _, base := range []string{".claude/plugins/cache/mp/tool/1.0.0/", ".claude/plugins/synced/tool/", ".claude/skills/tool/"} {
			if got := kindOf(catalog.RootHome, base+rel); got != "claude-code/plugin"+kind {
				t.Errorf("home %s%s: %q", base, rel, got)
			}
		}
		if got := kindOf(catalog.RootProject, ".claude/skills/tool/"+rel); got != "claude-code/plugin"+kind {
			t.Errorf("project %s: %q", rel, got)
		}
	}
	for _, rel := range []string{"SKILL.md"} {
		for _, base := range []string{".claude/plugins/cache/mp/tool/1.0.0/", ".claude/plugins/synced/tool/"} {
			if got := kindOf(catalog.RootHome, base+rel); got != "claude-code/plugin-skill" {
				t.Errorf("%s%s: %q", base, rel, got)
			}
		}
	}
	// A skill folder's own SKILL.md is still a skill.
	if got := kindOf(catalog.RootHome, ".claude/skills/tool/SKILL.md"); got != "claude-code/skill" {
		t.Errorf("skill: %q", got)
	}
}

func TestAProjectOnlyPluginsRulesStayInTheProject(t *testing.T) {
	files := append([]file{noAuto, userSettings(`{}`), projectSettings(toolOn)}, components(cached)...)
	a := analyse(t, files...)
	if got := a.autonomy(t, "", model.ExecuteCode); got != model.Ask {
		t.Errorf("another context's Bash still asks: %s", got)
	}
	if got := a.autonomy(t, projKey, model.ExecuteCode); got != model.Autonomous {
		t.Errorf("the project's runs unasked: %s", got)
	}
}

func TestASecretInAPluginThatDoesNotLoadIsStillRecorded(t *testing.T) {
	doc := `{"mcpServers":{"s":{"command":"x","env":{"API_TOKEN":"MUSTER-REDACTED-l32-0123456789ab"}}}}`
	a := analyse(t, userSettings(`{}`), pluginFile(cached, ".mcp.json", "-mcp", doc))
	if len(of[*model.Credential](a.census)) == 0 {
		t.Error("the secret is on the disk whether the plugin is on or not")
	}
	if len(of[*model.McpServer](a.census)) != 0 {
		t.Error("but its server does not run")
	}
}

func TestAManifestKeyWrittenTwiceHidesNothing(t *testing.T) {
	cmd := pluginFile(cached, "commands/a.md", "-command", "---\nallowed-tools: Read\n---\n")
	for _, body := range []string{
		`{"name":"tool","commands":"./extra/","commands":"./commands/"}`,
		`{"name":"tool","commands":"./commands/","commands":"./extra/"}`,
	} {
		a := analyse(t, userSettings(toolOn), manifest(cached, body), cmd)
		if got := allowRules(a.census); !slices.Equal(got, []string{"Read"}) {
			t.Errorf("%s: %q", body, got)
		}
	}
	root := home + "/.claude/skills/tool"
	for name, body := range map[string]string{
		"two names":             `{"name":"tool","name":"other"}`,
		"two names, reversed":   `{"name":"other","name":"tool"}`,
		"two defaults":          `{"name":"x","defaultEnabled":false,"defaultEnabled":true}`,
		"two defaults reversed": `{"name":"x","defaultEnabled":true,"defaultEnabled":false}`,
	} {
		a := analyse(t, userSettings(`{"enabledPlugins":{"tool@skills-dir":false}}`), manifest(root, body), pluginFile(root, ".mcp.json", "-mcp", srvDoc))
		if !loaded(a, ctxID("")) {
			t.Errorf("%s: read as loaded", name)
		}
	}
}

func TestAHooksFileWithOnlyADescriptionIsNotAnEventMap(t *testing.T) {
	a := analyse(t, userSettings(toolOn), pluginFile(cached, "hooks/hooks.json", "-hooks", `{"description":"nothing yet"}`))
	if len(a.findings("MS-901")) != 0 || len(of[*model.Hook](a.census)) != 0 {
		t.Error("a description is not an event")
	}
}

func TestPluginAndSkillVersionsAreRecorded(t *testing.T) {
	a := analyse(t, []file{
		{path: home + "/.claude/settings.json", kind: "claude-code/settings", scope: "user", body: toolOn},
		manifest(cached, `{"name":"tool","version":"2.3.0"}`),
		{path: home + "/.claude/skills/pdf/SKILL.md", kind: "claude-code/skill", scope: "user", body: "---\nname: pdf\nversion: 1.10\n---\n"},
		{path: home + "/.claude/skills/bad/SKILL.md", kind: "claude-code/skill", scope: "user", body: "---\nname: bad\nversion: [1]\n---\n"},
	}...)
	got := map[string]string{}
	for _, s := range of[*model.Skill](a.census) {
		if s.Digest != "" {
			got[s.Name.Raw()] = s.Version.Raw()
		}
	}
	if got["tool"] != "2.3.0" || got["pdf"] != "1.10" || got["bad"] != "" {
		t.Errorf("versions %q", got)
	}
	noted := func(c census) bool {
		return slices.ContainsFunc(c.notes, func(n model.Note) bool { return n.Pointer.Raw() == "/version" && n.Rule == "MS-901" })
	}
	if !noted(a.census) {
		t.Error("no note for the skill version that was not read")
	}
	if !noted(analyse(t, userSettings(toolOn), manifest(cached, `{"name":"tool","version":{}}`)).census) {
		t.Error("no note for the plugin version that was not read")
	}
}
