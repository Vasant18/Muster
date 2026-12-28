package catalog

import (
	"strings"
	"testing"
)

func TestBuiltinAllowlistLoads(t *testing.T) {
	a, err := AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"darwin", "linux", "windows"} {
		if len(a.ForOS(goos)) < 30 {
			t.Errorf("%s: only %d entries", goos, len(a.ForOS(goos)))
		}
	}
}

func TestAllowlistRefusesBadEntries(t *testing.T) {
	good := `{"kind":"x/y","os":["linux"],"root":"home","path":".x/y.json","scope":"user","format":"json","size":"config"}`
	for name, entry := range map[string]string{
		"dotdot":        strings.Replace(good, ".x/y.json", "../y.json", 1),
		"absolute":      strings.Replace(good, ".x/y.json", "/etc/y.json", 1),
		"glob class":    strings.Replace(good, ".x/y.json", ".x/[ab].json", 1),
		"question":      strings.Replace(good, ".x/y.json", ".x/?.json", 1),
		"backslash":     strings.Replace(good, ".x/y.json", `.x\\y.json`, 1),
		"empty seg":     strings.Replace(good, ".x/y.json", ".x//y.json", 1),
		"bad scope":     strings.Replace(good, `"user"`, `"everyone"`, 1),
		"bad format":    strings.Replace(good, `"json"`, `"xml"`, 1),
		"bad root":      strings.Replace(good, `"home"`, `"disk"`, 1),
		"search a home": strings.Replace(good, ".x/y.json", "*/y.json", 1),
		"relfixed":      strings.Replace(good, `"home"`, `"fixed"`, 1),
		"unknown":       strings.Replace(good, `"size":"config"`, `"size":"config","run":"yes"`, 1),
		"cred glob":     strings.Replace(good, `"size":"config"`, `"size":"config","credential":true`, 1),
		"winfixed nix":  `{"kind":"x/y","os":["linux"],"root":"fixed","path":"C:/x/y.json","scope":"system","format":"json","size":"config"}`,
	} {
		if name == "cred glob" {
			entry = strings.Replace(entry, ".x/y.json", ".x/*.json", 1)
		}
		doc := `{"schema":"muster.allowlist/1.0","version":"1","entries":[` + entry + `]}`
		if _, err := ParseAllowlist([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	doc := `{"schema":"muster.allowlist/1.0","version":"1","entries":[` + good + `,` + good + `]}`
	if _, err := ParseAllowlist([]byte(doc)); err == nil {
		t.Error("a repeated entry was accepted")
	}
}

func TestAllowEntryMatch(t *testing.T) {
	e := AllowEntry{Path: ".claude/skills/*/SKILL.md"}
	for rel, want := range map[string]bool{
		".claude/skills/a/SKILL.md":   true,
		".claude/skills/a/b/SKILL.md": false,
		".claude/skills/SKILL.md":     false,
		".claude/skills/a/skill.md":   false,
	} {
		if e.Match(rel) != want {
			t.Errorf("%s: %v", rel, !want)
		}
	}
}

// Every file a collector reads has to be nameable, or it never enters a bundle.
func TestAllowlistNamesCollectedFiles(t *testing.T) {
	a, err := AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ goos, root, path, kind, format string }{
		{"darwin", RootHome, "Library/Application Support/Code/User/settings.json", "vscode/settings", "json"},
		{"linux", RootHome, ".config/Code/User/settings.json", "vscode/settings", "json"},
		{"windows", RootHome, "AppData/Roaming/Code/User/settings.json", "vscode/settings", "json"},
		{"linux", RootProject, ".vscode/settings.json", "vscode/settings", "json"},
		{"darwin", RootHome, "Library/LaunchAgents/a.plist", "services/launchd", "plist"},
		{"darwin", RootFixed, "/Library/LaunchDaemons/a.plist", "services/launchd", "plist"},
		{"linux", RootHome, ".config/systemd/user/a.service", "services/systemd", "systemd"},
		{"linux", RootFixed, "/etc/systemd/system/a.service", "services/systemd", "systemd"},
		{"linux", RootProject, "compose.yaml", "services/compose", "yaml"},
		{"linux", RootHome, ".codex/config.toml", "codex/config", "toml"},
		{"linux", RootProject, ".cursor/mcp.json", "cursor/mcp", "json"},
		{"linux", RootHome, ".copilot/mcp-config.json", "copilot/mcp", "json"},
	} {
		var got []string
		for _, e := range a.ForOS(c.goos) {
			if e.Root == c.root && e.Match(c.path) {
				got = append(got, e.Kind+" "+e.Format)
			}
		}
		if len(got) != 1 || got[0] != c.kind+" "+c.format {
			t.Errorf("%s %s: %v, want %s %s", c.goos, c.path, got, c.kind, c.format)
		}
	}
}
