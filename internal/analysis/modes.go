package analysis

import (
	"cmp"
	"slices"
	"sort"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// modeEntry is one Agent.Modes key, split into its parts.
type modeEntry struct {
	key   string
	scope model.Scope
	name  string
	ctx   model.ID
	val   string
}

func parseModeKey(k string) (model.Scope, string, model.ID) {
	var ctx model.ID
	if i := strings.LastIndexByte(k, '@'); i >= 0 {
		ctx, k = model.ID(k[i+1:]), k[:i]
	}
	if s, rest, ok := strings.Cut(k, "."); ok && scopeRank(model.Scope(s)) > 0 {
		return model.Scope(s), rest, ctx
	}
	return model.ScopeUser, k, ctx
}

// scopeRank is the precedence of a settings scope: managed wins.
func scopeRank(s model.Scope) int {
	switch s {
	case model.ScopeManaged:
		return 5
	case model.ScopeFlag:
		return 4
	case model.ScopeLocal:
		return 3
	case model.ScopeProject:
		return 2
	case model.ScopeUser:
		return 1
	}
	return 0
}

var scopePrefixes = []string{"", "managed.", "flag.", "local.", "project.", "user."}

// modes lists the agent's entries with the given name that apply to the
// context (c may be nil for agent-wide settings).
func modes(a *model.Agent, c *model.Context, name string) []modeEntry {
	if a == nil {
		return nil
	}
	var out []modeEntry
	// Looked up, not searched: an agent has settings for each of its projects.
	add := func(k string) {
		v, ok := a.Modes[k]
		if !ok {
			return
		}
		if s, n, ctx := parseModeKey(k); n == name {
			out = append(out, modeEntry{key: k, scope: s, name: n, ctx: ctx, val: strings.TrimSpace(v.Raw())})
		}
	}
	for _, prefix := range scopePrefixes {
		add(prefix + name)
		if c != nil {
			add(prefix + name + "@" + string(c.ID))
		}
	}
	return out
}

// pick returns the entry that wins: the highest scope, then a
// context-specific key, then the looser value.
func pick(es []modeEntry) (modeEntry, bool) {
	var best modeEntry
	found := false
	for _, e := range es {
		if !found || better(e, best) {
			best, found = e, true
		}
	}
	return best, found
}

func better(e, best modeEntry) bool {
	if r1, r2 := scopeRank(e.scope), scopeRank(best.scope); r1 != r2 {
		return r1 > r2
	}
	if (e.ctx != "") != (best.ctx != "") {
		return e.ctx != ""
	}
	if e.val != best.val {
		return looserMode(e.name, e.val, best.val)
	}
	return e.key < best.key
}

// mode resolves one setting for a context.
func mode(a *model.Agent, c *model.Context, name string) (modeEntry, bool) {
	return pick(modes(a, c, name))
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on", "disable", "disabled":
		return true
	}
	return false
}

// norm folds a mode value for comparison.
func norm(v string) string { return strings.ToLower(strings.TrimSpace(v)) }

// permissionMode resolves the effective permission mode and lists the
// loosening values that were set but are not applied (project and local
// bypass or auto, or one that managed settings disable).
func permissionMode(a *model.Agent, c *model.Context) (eff modeEntry, ok bool, attempted []modeEntry) {
	disabled, noAuto := false, false
	for _, e := range modes(a, c, model.ModeDisableBypass) {
		if e.scope == model.ScopeManaged && truthy(e.val) {
			disabled = true
		}
	}
	for _, e := range modes(a, c, model.ModeDisableAuto) {
		if e.scope == model.ScopeManaged && e.val == "disable" {
			noAuto = true
		}
	}
	claude := a != nil && a.Tool == "claude-code" && a.AgentKind == model.CodingAgent
	readings := modes(a, c, model.ModePermissionReadings)
	var keep []modeEntry
	for _, e := range modes(a, c, model.ModePermission) {
		values := []string{e.val}
		for _, r := range readings {
			if r.scope == e.scope && r.ctx == e.ctx {
				values = append(values, strings.Split(r.val, "\n")...)
			}
		}
		slices.Sort(values)
		var best modeEntry
		found := false
		for _, value := range slices.Compact(values) {
			x := e
			x.val = strings.TrimSpace(value)
			v := norm(x.val)
			ignored := (v == "bypasspermissions" || v == "auto" || v == "dangerous") && (e.scope == model.ScopeProject || e.scope == model.ScopeLocal)
			if v == "bypasspermissions" && disabled || v == "auto" && noAuto {
				ignored = true
			}
			if ignored {
				attempted = append(attempted, x)
				continue
			}
			// A value Claude Code does not know leaves it in its starting mode.
			if claude && !knownClaudeMode(x.val) {
				x.key, x.val = "", "auto"
				if noAuto {
					x.val = "default"
				}
			}
			if !found || looserEffect(x.val, best.val) {
				best, found = x, true
			}
		}
		if found {
			keep = append(keep, best)
		}
	}
	eff, ok = pick(keep)
	// Claude Code starts in auto mode when no mode is configured.
	if claude && !noAuto && !ok {
		eff, ok = modeEntry{name: model.ModePermission, val: "auto"}, true
	}
	// A subagent definition can only loosen: the agent can run as the subagent,
	// so the effective mode is the loosest of the settings' mode and every
	// subagent mode that applies. It is ranked by what it does to autonomy, not
	// by the settings' order (a subagent saying dontAsk or plan is no looser
	// than anything), and a value that is not a known loosening mode never
	// replaces a known one. A subagent's mode takes no part in scope
	// precedence, and the settings-only rule that a project file's bypass or
	// auto is ignored does not apply to it. Managed settings that disable
	// bypass mode still rule it out.
	subs := modes(a, c, model.ModeSubagentPermission)
	sort.Slice(subs, func(i, j int) bool { return subs[i].key < subs[j].key })
	for _, e := range subs {
		if norm(e.val) == "bypasspermissions" && disabled || norm(e.val) == "auto" && noAuto {
			continue
		}
		cur := 0
		if ok {
			cur = loosening(eff.val)
		}
		if loosening(e.val) > cur {
			eff, ok = e, true
		}
	}
	return eff, ok, attempted
}

// knownClaudeMode reports a value Claude Code reads. It must be written
// exactly, except for one at least as loose as the auto mode a value it does
// not know falls back to: that is read in any case.
func knownClaudeMode(v string) bool {
	switch v {
	case "default", "manual", "plan", "dontAsk", "acceptEdits":
		return true
	}
	return norm(v) == "auto" || norm(v) == "bypasspermissions"
}

// looserEffect orders two permission modes by what they let run unasked, then
// by what they refuse: dontAsk and plan refuse, the default asks.
func looserEffect(a, b string) bool {
	if la, lb := loosening(a), loosening(b); la != lb {
		return la > lb
	}
	asks := func(v string) int {
		switch permissive(v) {
		case "dontAsk":
			return 0
		case "plan":
			return 1
		}
		return 2
	}
	if x, y := asks(a), asks(b); x != y {
		return x > y
	}
	return a > b
}

// loosening ranks a permission mode by how much autonomy it gives: 0 for the
// modes that ask or restrict and for any value that is not a known loosening
// mode, 1 for accepting edits, 2 for auto, 3 for bypass.
func loosening(v string) int {
	switch permissive(v) {
	case "acceptEdits", "auto_edit":
		return 1
	case "auto":
		return 2
	case "bypass", "yolo":
		return 3
	}
	return 0
}

// Looseness orders (MS-110 and merging); a higher rank is looser.
var modeOrder = map[string][]string{
	model.ModePermission: {"plan", "chat", "default", "approve", "acceptedits", "smart", "smart_approve", "dontask", "auto_edit", "auto", "yolo", "bypasspermissions"},

	// Zed's default for a tool with no rule of its own.
	model.ModeToolPermissionDefault: {"deny", "confirm", "allow"},
	model.ModeApproval:              {"untrusted", "on-request", "on-failure", "never"},
	model.ModeSandbox:               {"read-only", "workspace-write", "danger-full-access"},

	// Any other value is unknown, which ranks looser: auto counts as off only on "disable".
	model.ModeDisableAuto:         {"disable", "off"},
	model.ModeSandboxEnabled:      {"true", "false", "unknown"},
	model.ModeSandboxAutoAllow:    {"false", "true"},
	model.ModeSandboxRetry:        {"false", "true"},
	model.ModeSandboxFailClosed:   {"true", "false"},
	model.ModeSandboxStrict:       {"true", "false"},
	model.ModeSandboxManagedHosts: {"true", "false"},
}

// modeRank returns the looseness rank of a value, or -1 when unknown.
func modeRank(name, v string) int {
	if name == model.ModePermission {
		switch norm(v) {
		case "manual", "normal":
			v = "default"
		case "accept-edits":
			v = "acceptedits"
		case "dangerous":
			v = "bypasspermissions"
		}
	}
	o, ok := modeOrder[name]
	if !ok {
		if truthy(v) {
			return 1
		}
		return 0
	}
	for i, x := range o {
		if x == norm(v) {
			return i
		}
	}
	return -1
}

// listModes hold one item per line; every item of every reading counts.
var listModes = map[string]bool{model.ModeAdditionalDirs: true, model.ModeSandboxHosts: true, model.ModeSandboxOpenings: true,
	model.ModeAutoMode: true, model.ModeSkillsOn: true, model.ModeSubagentTools: true, model.ModeTerminalAutoApprove: true,
	model.ModeEditsAutoApprove: true, model.ModeURLsAutoApprove: true, model.ModeTrustedFolders: true, model.ModeCITriggers: true,
	model.ModeCISecrets: true, model.ModeCIUses: true, model.ModeUnattendedServers: true, model.ModePermissionReadings: true,
	model.ModeExtensionGallery: true, model.ModeReadConfigFrom: true, model.ModeModelEndpoints: true, model.ModeDataDestinations: true,
	model.ModeEditorSandboxOpening: true, model.ModeExtensions: true, model.ModeACPCommand: true,
	model.ModeACPLaunch: true, model.ModeACPType: true, model.ModeAgentProfiles: true,
	model.ModeMergeBehavior: true, model.ModeModelProvider: true, model.ModeRecipeRepository: true}

func union(a, b string) string {
	l := append(strings.Split(a, "\n"), strings.Split(b, "\n")...)
	slices.Sort(l)
	return strings.Join(slices.Compact(l), "\n")
}

func both(a, b string) string {
	other := strings.Split(b, "\n")
	l := slices.DeleteFunc(strings.Split(a, "\n"), func(s string) bool { return !slices.Contains(other, s) })
	slices.Sort(l)
	return strings.Join(slices.Compact(l), "\n")
}

// LooserModes adds the settings of o to m, keeping the looser value of one that
// both set.
func LooserModes(m, o map[string]model.Text) map[string]model.Text {
	for k, v := range o {
		old, ok := m[k]
		_, name, _ := parseModeKey(k)
		// Two readings that differ: the sandbox may or may not be on.
		if ok && name == model.ModeSandboxEnabled && norm(old.Raw()) != norm(v.Raw()) {
			m[k] = model.T("unknown")
			continue
		}
		if ok && listModes[name] {
			m[k] = model.T(union(old.Raw(), v.Raw()))
			continue
		}
		if ok && name == model.ModeSkillsOff {
			// Off only where every reading turns it off.
			m[k] = model.T(both(old.Raw(), v.Raw()))
			continue
		}
		// Which of two modes is looser depends on the tool and on what is
		// turned off, so both are kept for permissionMode to judge.
		if ok && name == model.ModePermission && old.Raw() != v.Raw() {
			rk := strings.Replace(k, model.ModePermission, model.ModePermissionReadings, 1)
			m[rk] = model.T(union(union(old.Raw(), v.Raw()), cmp.Or(m[rk].Raw(), old.Raw())))
		}
		if !ok || looserMode(name, v.Raw(), old.Raw()) {
			if m == nil {
				m = map[string]model.Text{}
			}
			m[k] = v
		}
	}
	return m
}

// looserMode reports whether a is looser than b for the named setting. A value
// the setting's order does not list ranks just under its loosest one, which it
// must not hide, and over the rest.
func looserMode(name, a, b string) bool {
	rank := func(v string) float64 {
		if r := modeRank(name, v); r >= 0 {
			return float64(r)
		}
		return float64(len(modeOrder[name])) - 1.5
	}
	if ra, rb := rank(a), rank(b); ra != rb {
		return ra > rb
	}
	return a > b
}

// permissive is the permission-mode family of a value. Loosening values are
// read without case; restricting values must be spelled exactly, because a
// product falls back to its default for a value it does not know.
func permissive(v string) string {
	switch norm(v) {
	case "bypasspermissions", "dangerous":
		return "bypass"
	case "accept-edits":
		return "acceptEdits"
	case "yolo":
		return "yolo"
	case "auto":
		return "auto"
	case "acceptedits":
		return "acceptEdits"
	case "auto_edit":
		return "auto_edit"
	}
	switch strings.TrimSpace(v) {
	case "plan":
		return "plan"
	case "dontAsk":
		return "dontAsk"
	}
	return "default"
}

// codexSandboxRank orders Codex sandbox settings including network access.
func codexSandboxRank(a *model.Agent, c *model.Context) (int, string) {
	sb, ok := mode(a, c, model.ModeSandbox)
	v := "workspace-write"
	if ok {
		v = norm(sb.val)
	}
	net, _ := mode(a, c, model.ModeNetwork)
	switch v {
	case "read-only":
		return 0, v
	case "workspace-write":
		if truthy(net.val) {
			return 2, "workspace-write with network"
		}
		return 1, v
	case "danger-full-access":
		return 3, v
	}
	return 3, v
}
