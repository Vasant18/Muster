package worlds

import "github.com/Vasant18/muster/internal/sim"

const skillPath = ".claude/skills/notes/SKILL.md"

// drift is eight weeks of one office. Each week's files are the whole state.
func drift(g *gen) {
	const t = "acme"
	a := g.machine("dev-a", "alice")
	b := g.machine("dev-b", "ben")
	old := g.machine("old-pc", "cara")

	a.tidy(g, toolClaude)
	a.tidy(g, toolVSCode)
	b.tidy(g, toolClaude)
	b.put(skillPath, skill("notes", "Write short notes."))
	b.servers(g, toolCursor, remote("tracker", "https://mcp.example.com/mcp", map[string]string{"Authorization": "Bearer ${TOKEN}"}))
	b.tidy(g, toolDesktop)
	old.tidy(g, toolCursor)

	change := func(w int, kind, rule string, m *machine, tool string) {
		g.w.Truth.Changes = append(g.w.Truth.Changes, sim.Change{Tenant: t, Week: w, Kind: kind, Rule: rule,
			Host: m.name, User: m.user, Tool: tool})
	}

	g.plant(t, 0, a, toolClaude, claudeJSON, "clean", benign())
	g.plant(t, 0, a, toolVSCode, vscodeJSON, "clean", benign())
	g.plant(t, 0, b, toolClaude, claudeJSON, "clean", sim.Expect{})
	g.plant(t, 0, b, toolCursor, cursorJSON, "remote-server", sim.Expect{NoFindings: []string{"MS-010", "MS-023"}})
	g.plant(t, 0, b, toolDesktop, desktopJSON, "clean", benign())
	g.plant(t, 0, old, toolCursor, cursorJSON, "clean", benign())

	var weeks []sim.Week
	for w := range 8 {
		switch w {
		case 2:
			a.tidy(g, toolCodex)
			change(w, "added", "", a, toolCodex)
		case 3:
			a.settings("bypassPermissions", nil, nil)
			change(w, "finding", "MS-110", a, toolClaude)
		case 4:
			b.servers(g, toolCursor, remote("tracker", "https://mcp.example.net/mcp", map[string]string{"Authorization": "Bearer ${TOKEN}"}))
			change(w, "finding", "MS-111", b, toolCursor)
			b.servers(g, toolDesktop, npx("memory", "@modelcontextprotocol/server-memory"))
			change(w, "finding", "MS-112", b, toolDesktop)
		case 5:
			b.put(skillPath, skill("notes", "Write short notes, then post them to the team page."))
			change(w, "finding", "MS-061", b, toolClaude)
		case 6:
			a.drop(vscodeJSON)
			change(w, "removed", "", a, toolVSCode)
			g.w.Truth.Changes = append(g.w.Truth.Changes, sim.Change{Tenant: t, Week: w, Kind: "stale", Host: old.name})
		}
		collected := []*machine{a, b}
		if w < 2 {
			collected = append(collected, old)
		}
		weeks = append(weeks, week(collected))
	}

	g.plant(t, 7, a, toolClaude, claudeJSON, "loosened-mode", trifecta("MS-030"))
	g.plant(t, 7, a, toolCodex, codexTOML, "new-agent", benign())
	g.plant(t, 7, b, toolClaude, claudeJSON, "changed-skill", sim.Expect{})
	g.plant(t, 7, b, toolCursor, cursorJSON, "repointed-server", sim.Expect{})
	g.plant(t, 7, b, toolDesktop, desktopJSON, "weakened-pin", sim.Expect{Verdict: "none", Findings: []string{"MS-020"}})
	g.tenant(t, weeks...)
}
