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
		"dotdot":       strings.Replace(good, ".x/y.json", "../y.json", 1),
		"absolute":     strings.Replace(good, ".x/y.json", "/etc/y.json", 1),
		"glob class":   strings.Replace(good, ".x/y.json", ".x/[ab].json", 1),
		"question":     strings.Replace(good, ".x/y.json", ".x/?.json", 1),
		"backslash":    strings.Replace(good, ".x/y.json", `.x\\y.json`, 1),
		"empty seg":    strings.Replace(good, ".x/y.json", ".x//y.json", 1),
		"bad scope":    strings.Replace(good, `"user"`, `"everyone"`, 1),
		"bad format":   strings.Replace(good, `"json"`, `"xml"`, 1),
		"bad root":     strings.Replace(good, `"home"`, `"disk"`, 1),
		"relfixed":     strings.Replace(good, `"home"`, `"fixed"`, 1),
		"unknown":      strings.Replace(good, `"size":"config"`, `"size":"config","run":"yes"`, 1),
		"cred glob":    strings.Replace(good, `"size":"config"`, `"size":"config","credential":true`, 1),
		"winfixed nix": `{"kind":"x/y","os":["linux"],"root":"fixed","path":"C:/x/y.json","scope":"system","format":"json","size":"config"}`,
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
