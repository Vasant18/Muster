package analysis

import (
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
)

// claudeSandbox is Claude Code's Bash sandbox in one context, after its
// settings are combined across scopes.
type claudeSandbox struct {
	state     model.Sandbox // "" when no file says anything about it
	autoAllow bool          // sandboxed Bash runs without asking
	holes     []string      // each thing that lets a command out, whether or not it is on
}

var sandboxModes = []string{model.ModeSandboxEnabled, model.ModeSandboxAutoAllow, model.ModeSandboxRetry, model.ModeSandboxFailClosed,
	model.ModeSandboxStrict, model.ModeSandboxManagedHosts, model.ModeSandboxHosts, model.ModeSandboxOpenings}

// sandboxOf reads the context's sandbox. It shuts the shell's way out only
// when it surely runs, no command can leave it and no new host can be reached.
func sandboxOf(a *model.Agent, c *model.Context, perms []*model.Permission) claudeSandbox {
	var s claudeSandbox
	if !slices.ContainsFunc(sandboxModes, func(n string) bool { return len(modes(a, c, n)) > 0 }) {
		return s
	}
	value := func(name, unset string) string {
		if e, ok := mode(a, c, name); ok {
			return norm(e.val)
		}
		return unset
	}
	managedHosts := slices.ContainsFunc(modes(a, c, model.ModeSandboxManagedHosts), func(e modeEntry) bool {
		return e.scope == model.ScopeManaged && norm(e.val) == "true"
	})
	enabled := value(model.ModeSandboxEnabled, "false")
	s.holes = sandboxHoles(a, c, perms, managedHosts, value)
	if enabled == "false" {
		s.state = model.SandboxNone
		return s
	}
	// Auto-allow was on by default before 2.1.324.
	unset := "false"
	if !atLeast(a.ToolVersion.Raw(), 2, 1, 324) {
		unset = "true"
	}
	s.autoAllow = value(model.ModeSandboxAutoAllow, unset) != "false"
	s.state = model.SandboxWorkspaceWrite
	if enabled == "true" && len(s.holes) == 0 {
		s.state = model.SandboxWorkspaceWriteNoNetwork
	}
	return s
}

// sandboxHoles lists what keeps an enabled sandbox from shutting the way out.
func sandboxHoles(a *model.Agent, c *model.Context, perms []*model.Permission, managedHosts bool,
	value func(name, unset string) string) []string {
	var holes []string
	add := func(when bool, what string) {
		if when {
			holes = append(holes, what)
		}
	}
	each := func(name, what string, counts func(modeEntry, string) bool) {
		for _, e := range modes(a, c, name) {
			for _, l := range strings.Split(e.val, "\n") {
				add(counts == nil || counts(e, l), what+l)
			}
		}
	}
	on := value(model.ModeSandboxEnabled, "false")
	add(on != "true" && on != "false", "enabled cannot be read")
	add(value(model.ModeSandboxFailClosed, "false") != "true", "commands run unsandboxed where the sandbox cannot start")
	add(retries(a, c), "a command may be run again outside it")
	add(!managedHosts && value(model.ModeSandboxStrict, "false") != "true", "a host off the allow list is not refused")
	each(model.ModeSandboxOpenings, "", nil)
	each(model.ModeSandboxHosts, "", func(e modeEntry, _ string) bool { return !managedHosts || e.scope == model.ScopeManaged })
	each(model.ModeAdditionalDirs, "working directory ", func(_ modeEntry, l string) bool { return outsideProject(l) })
	for _, p := range perms {
		add(widensSandbox(p, managedHosts), "allow rule "+ruleText(p))
	}
	slices.Sort(holes)
	return slices.Compact(holes)
}

// retries says whether a command may be run again outside the sandbox. A false
// in the user's own settings holds against a project's true.
func retries(a *model.Agent, c *model.Context) bool {
	win, ok := mode(a, c, model.ModeSandboxRetry)
	if !ok {
		return true
	}
	if win.scope == model.ScopeProject && slices.ContainsFunc(modes(a, c, model.ModeSandboxRetry), func(e modeEntry) bool {
		return e.scope == model.ScopeUser && norm(e.val) == "false"
	}) {
		return false
	}
	return norm(win.val) != "false"
}

// widensSandbox: an allow rule that Claude Code adds to the sandbox's lists, as
// a host to reach or a place to write outside the project.
func widensSandbox(p *model.Permission, managedHosts bool) bool {
	if p.Decision != model.DecisionAllow {
		return false
	}
	r := parseRule(ruleText(p))
	switch {
	case strings.EqualFold(r.tool, "WebFetch"):
		return strings.HasPrefix(strings.ToLower(r.spec), "domain:") && (!managedHosts || p.Scope == model.ScopeManaged)
	case strings.EqualFold(r.tool, "Edit"):
		// "//x" is from the root. "/x" is from the settings file's own place: the
		// project for a project or local file, ~/.claude for the user's.
		spec := r.spec
		if p.Scope == model.ScopeProject || p.Scope == model.ScopeLocal {
			if !strings.HasPrefix(spec, "//") {
				spec = strings.TrimPrefix(spec, "/")
			}
		}
		return r.hasSpec && outsideProject(spec)
	}
	return false
}

// outsideProject: a path that may lie outside the project. Claude Code lets
// sandboxed commands write to the directories it is given.
func outsideProject(p string) bool {
	p = strings.TrimSpace(p)
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || strings.HasPrefix(p, "~") || strings.HasPrefix(p, "$") ||
		strings.HasPrefix(p, "%") || strings.Contains(p, ":") ||
		slices.Contains(strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }), "..")
}

// atLeast compares a "major.minor.patch" version; a value that is not one is older.
func atLeast(v string, want ...int) bool {
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".")
	if len(parts) != len(want) {
		return false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return false
		}
		if n != want[i] {
			return n > want[i]
		}
	}
	return true
}

// autoModeLoosens lists what the user's and managed autoMode settings loosen.
// Claude Code does not read autoMode from project files.
func autoModeLoosens(a *model.Agent, c *model.Context) (lines []string) {
	es := modes(a, c, model.ModeAutoMode)
	slices.SortFunc(es, func(x, y modeEntry) int { return strings.Compare(x.key, y.key) })
	for _, e := range es {
		if e.scope == model.ScopeManaged || e.scope == model.ScopeUser {
			lines = append(lines, strings.Split(e.val, "\n")...)
		}
	}
	slices.Sort(lines)
	return slices.Compact(lines)
}

// overridable is a skill Claude Code's skillOverrides reaches: a SKILL.md in a
// skills directory, not a plugin's.
func overridable(s *model.Skill) bool {
	if len(s.Evidence) == 0 || !strings.HasSuffix(s.Evidence[0].Path.Raw(), "/SKILL.md") {
		return false
	}
	dir := s.Dir.Raw()
	i := strings.LastIndexByte(dir, '/')
	return i >= 0 && strings.HasSuffix(dir[:i], "/.claude/skills")
}

func dirName(s *model.Skill) string {
	dir := s.Dir.Raw()
	return dir[strings.LastIndexByte(dir, '/')+1:]
}

// skillOff says whether the context's settings turn the skill off. The skill's
// author chooses its name, so it must be the directory's too, and a name that
// two skills claim hides neither.
func (w *world) skillOff(c *model.Context, s *model.Skill) bool {
	a := w.agentBy[s.Agent]
	name := s.Name.Raw()
	if a == nil || a.Tool != "claude-code" || name == "" || !overridable(s) || s.Ambiguous || dirName(s) != name {
		return false
	}
	// The highest scope that names the skill decides; within one, on wins.
	off, on := 0, 0
	// The values are read as written: trimming one would change a name.
	names := func(e modeEntry) []string { return strings.Split(a.Modes[e.key].Raw(), "\n") }
	for _, e := range modes(a, c, model.ModeSkillsOff) {
		if slices.Contains(names(e), name) {
			off = max(off, scopeRank(e.scope))
		}
	}
	for _, e := range modes(a, c, model.ModeSkillsOn) {
		if l := names(e); slices.Contains(l, name) || slices.Contains(l, model.AllSkills) {
			on = max(on, scopeRank(e.scope))
		}
	}
	if off <= on {
		return false
	}
	return !slices.ContainsFunc(w.skills, func(o *model.Skill) bool {
		return o.Agent == s.Agent && o.Dir.Raw() != s.Dir.Raw() && overridable(o) &&
			(o.Name.Raw() == name || dirName(o) == name)
	})
}

// skillOffEverywhere: off in every context that loads it. A project's skill
// loads in that project alone.
func (w *world) skillOffEverywhere(s *model.Skill) bool {
	ctxs := w.ctxOf[s.Agent]
	a := w.agentBy[s.Agent]
	if a == nil {
		return false
	}
	if dir, _, ok := strings.Cut(s.Dir.Raw(), "/.claude/skills/"); ok {
		user := a.OSUser.Raw()
		if key := collect.ProjectKey(dir, user); key != "~"+user {
			if i := slices.IndexFunc(ctxs, func(c *model.Context) bool { return c.Project.Raw() == key }); i >= 0 {
				ctxs = ctxs[i : i+1]
			}
		}
	}
	return len(ctxs) > 0 && !slices.ContainsFunc(ctxs, func(c *model.Context) bool { return !w.skillOff(c, s) })
}

// bashUnrestricted: every shell command already ran without asking. A rule for
// some commands does not make it so.
func (ca *ctxAnalysis) bashUnrestricted() bool {
	names := []string{"Bash"}
	covers := func(d model.Decision, loose bool) bool {
		return slices.ContainsFunc(ca.perms, func(p *model.Permission) bool {
			r := parseRule(ruleText(p))
			return p.Decision == d && r.whole() && r.matches(names, loose)
		})
	}
	switch {
	case covers(model.DecisionDeny, false):
		return false
	case ca.pmode == "bypass" || ca.sandbox.autoAllow && ca.pmode != "plan":
		return true
	}
	return covers(model.DecisionAllow, true) && !covers(model.DecisionAsk, false)
}

// repositorySandboxRule is MS-033 for a project or local file that turns on a
// sandbox whose commands then run without asking. A file that sets the
// auto-allow key itself is reported for that.
func (w *world) repositorySandboxRule() {
	repository := func(e modeEntry) bool { return e.scope == model.ScopeProject || e.scope == model.ScopeLocal }
	for _, c := range w.contexts {
		ca := w.ctxa[c.ID]
		if ca.a == nil || !ca.sandbox.autoAllow {
			continue
		}
		on, ok := mode(ca.a, c, model.ModeSandboxEnabled)
		if !ok || !repository(on) || slices.ContainsFunc(modes(ca.a, c, model.ModeSandboxAutoAllow), func(e modeEntry) bool {
			return repository(e) && truthy(e.val)
		}) {
			continue
		}
		w.emit("MS-033", c.ID, model.High, "", on.key+" turns on a sandbox whose commands run without asking, from a project file",
			modeEvidence(ca.a, model.ModeSandboxEnabled), on.key)
	}
}
