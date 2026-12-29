package analysis

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// The tools whose allow rules can let Claude Code reach a file. A rule that
// lets it write a file is counted as letting it read the file.
var fileTools = []string{"Read", "Glob", "Grep", "LS", "Edit", "MultiEdit", "Write", "NotebookEdit"}

// readNarrowing returns the Read allow rules of a Claude Code context whose
// reading is shown to stay inside its project, or "". It needs a rule that
// refuses the rest, at least one Read rule for a path in the project, and
// nothing anywhere that reaches further. narrowedToPublic checks the project.
func (w *world) readNarrowing(ca *ctxAnalysis) string {
	if ca.a == nil || ca.product != "claude-code" || isUserContext(ca.c) {
		return ""
	}
	pm, _, _ := permissionMode(ca.a, ca.c)
	switch norm(pm.val) {
	case "", "default", "manual", "plan", "acceptedits", "dontask":
	default:
		return ""
	}
	refused := ca.pmode == "dontAsk"
	var paths []string
	for _, p := range ca.perms {
		r := parseRule(ruleText(p))
		switch {
		case p.Decision == model.DecisionDeny && r.tool == "Read" && (!r.hasSpec || r.spec == "//**"):
			refused = true
		case p.Decision == model.DecisionAllow && reachesFurther(r):
			return ""
		case p.Decision == model.DecisionAllow && r.tool == "Read":
			paths = append(paths, r.spec)
		}
	}
	if !refused || w.widened(ca) || w.settingsUnread(ca) {
		return ""
	}
	slices.Sort(paths)
	return strings.Join(slices.Compact(paths), "\n")
}

// reachesFurther reports that an allow rule may let a file tool out of the
// project: it names one without a path, or with a path that can be outside.
func reachesFurther(r rule) bool {
	if !r.matches(fileTools, true) {
		return false
	}
	spec := strings.TrimSpace(r.spec)
	return !r.hasSpec || r.whole() || strings.HasPrefix(spec, "!") || strings.ContainsAny(spec, "{}") || outsideProject(spec)
}

// widened reports whether something other than a permission rule can let the
// context read outside the project.
func (w *world) widened(ca *ctxAnalysis) bool {
	for _, e := range modes(ca.a, ca.c, model.ModeAdditionalDirs) {
		if slices.ContainsFunc(strings.Split(e.val, "\n"), outsideProject) {
			return true
		}
	}
	// A hook on either event can approve a call that would be refused.
	for _, h := range w.hooks {
		if c := w.ctxBy[h.Context]; c != nil && c.Agent == ca.c.Agent && (c.ID == ca.c.ID || isUserContext(c)) {
			if ev := strings.TrimSpace(h.Event.Raw()); ev == "PreToolUse" || ev == "PermissionRequest" {
				return true
			}
		}
	}
	for _, s := range w.skills {
		if s.Agent != ca.c.Agent || w.skillOff(ca.c, s) {
			continue
		}
		for _, t := range s.DeclaredTools {
			if reachesFurther(parseRule(t.Raw())) {
				return true
			}
		}
	}
	return false
}

// settingsUnread reports that a Claude Code settings file may hold a rule that
// was not seen.
func (w *world) settingsUnread(ca *ctxAnalysis) bool {
	mine := w.in.HostSources[ca.a.Host]
	elsewhere := func(id model.ID) bool {
		for host, set := range w.in.HostSources {
			if host != ca.a.Host && set[id] && !mine[id] {
				return true
			}
		}
		return false
	}
	claude := func(path string) bool {
		p := "/" + strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
		return strings.Contains(p, "/.claude/") || strings.HasSuffix(p, "/.claude.json") || strings.Contains(p, "/managed-settings")
	}
	for _, s := range w.sources {
		if s.Parse == model.ParseRefused && claude(s.Path.Raw()) && !elsewhere(s.ID) {
			return true
		}
	}
	for _, n := range w.in.Notes {
		if elsewhere(n.Source) {
			continue
		}
		pointer := n.Pointer.Raw()
		switch {
		case n.Rule == "MS-902" && n.Reason == "limits": // files or projects left out of the bundle
			return true
		case n.Rule == "MS-902" && n.Reason == "collection-note" && leftOut(n.Message.Raw(), claude):
			return true
		case (n.Rule == "MS-900" || n.Rule == "MS-902") && claude(n.Path.Raw()):
			return true
		case n.Rule == "MS-901" && claude(n.Path.Raw()) && (strings.HasPrefix(pointer, "/permissions") || strings.HasPrefix(pointer, "/hooks")):
			return true
		}
	}
	return false
}

// leftOut reports a collector's remark that files were not read for a count
// limit, or that names a Claude Code file.
func leftOut(remark string, claude func(string) bool) bool {
	return strings.HasPrefix(remark, "too-many ") || strings.HasPrefix(remark, "the bundle holds at most ") || claude(remark)
}

// isCheckout reports that a project is a folder of its own, not a home folder,
// a system folder or a whole disk.
func isCheckout(project string) bool {
	p := strings.ToLower(strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(project), `\`, "/"), "/"))
	if rest, ok := strings.CutPrefix(p, "~"); ok {
		return strings.Contains(rest, "/")
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(parts) > 0 && strings.HasSuffix(parts[0], ":") {
		parts = parts[1:]
	}
	if len(parts) < 2 {
		return false
	}
	return len(parts) > 2 || (parts[0] != "home" && parts[0] != "users")
}
