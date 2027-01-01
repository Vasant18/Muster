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

// A tool's conversation history, transcripts and session state are not
// configuration, and no entry may name them.
func TestAllowlistNeverNamesConversationFiles(t *testing.T) {
	a, err := AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		".claude/history.jsonl", ".claude/projects/-home-a-b/0123.jsonl", ".claude/sessions/0123.json",
		".claude/todos/0123.json", ".claude/shell-snapshots/0123.sh", ".claude/file-history/0123/a",
		".codex/history.jsonl", ".codex/sessions/2027/01/02/rollout-0123.jsonl", ".codex/log/codex.log",
		".gemini/tmp/0123/chats/session.json", ".gemini/history/0123/a",
		".cursor/chats/0123.json", ".copilot/history-session-state/0123.json", ".copilot/session-state/0123/events.jsonl",
		"Library/Application Support/Claude/Local Storage/leveldb/000003.log",
		"Library/Application Support/Code/User/History/0123/entries.json",
		"Library/Application Support/Code/User/workspaceStorage/0123/state.vscdb",
		"Library/Application Support/Code/User/globalStorage/state.vscdb",
		".config/Code/User/workspaceStorage/0123/state.vscdb",
		"AppData/Roaming/Code/User/globalStorage/state.vscdb",
	} {
		for _, e := range a.Entries {
			if e.Match(p) {
				t.Errorf("%s is named by %s %s", p, e.Kind, e.Path)
			}
		}
	}
}

// A limit cuts the files of a tool and place in the order of the list, so the
// one file a tool always reads comes before a folder of any number of them.
func TestARuleFileOfItsOwnComesBeforeAFolderOfThem(t *testing.T) {
	al, err := AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, goos := range []string{"darwin", "linux", "windows"} {
		last := map[string]catalogRank{}
		for _, e := range al.ForOS(goos) {
			_, what, _ := strings.Cut(e.Kind, "/")
			if what != "rules" && what != "instructions" && what != "hints" {
				continue
			}
			at, rest := e.Kind+" "+e.Root, e.Path
			for s, ok := strings.CutPrefix(rest, "*/"); ok; s, ok = strings.CutPrefix(rest, "*/") {
				at, rest = e.Kind+" "+e.Root+" nested", s
			}
			rank := 0
			if strings.Contains(rest, "*") {
				rank = 1
				if strings.Contains(rest, "/") {
					rank = 2
				}
			}
			if rank < last[at].rank {
				t.Errorf("%s, %s: %s comes after %s", goos, at, e.Path, last[at].path)
				continue
			}
			last[at] = catalogRank{rank, e.Path}
			seen++
		}
	}
	if seen < 150 {
		t.Errorf("only %d entries checked", seen)
	}
}

type catalogRank struct {
	rank int // a file, a pattern of files, a folder of files
	path string
}
