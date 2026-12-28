package analysis

import (
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// claudeSandbox is Claude Code's Bash sandbox in one context, after its
// settings are combined across scopes.
type claudeSandbox struct {
	state     model.Sandbox // "" when no file says anything about it
	autoAllow bool          // sandboxed Bash runs without asking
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
	closed := enabled == "true" &&
		value(model.ModeSandboxFailClosed, "false") == "true" &&
		!retries(a, c) &&
		(managedHosts || value(model.ModeSandboxStrict, "false") == "true") &&
		len(modes(a, c, model.ModeSandboxOpenings)) == 0 &&
		!slices.ContainsFunc(modes(a, c, model.ModeSandboxHosts), func(e modeEntry) bool {
			return !managedHosts || e.scope == model.ScopeManaged
		}) &&
		!slices.ContainsFunc(perms, func(p *model.Permission) bool { return widensSandbox(p, managedHosts) })
	if closed {
		s.state = model.SandboxWorkspaceWriteNoNetwork
	}
	return s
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
		return strings.HasPrefix(r.spec, "~") || strings.HasPrefix(r.spec, "//")
	}
	return false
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
