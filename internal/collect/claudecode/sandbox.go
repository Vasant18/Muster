package claudecode

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// sandbox is what one settings file says about the Bash sandbox. Every
// occurrence of a key counts, and a value of the wrong kind takes the reading
// that leaves the sandbox weaker.
type sandbox struct {
	b       *builder
	t       *target
	scope   model.Scope
	flags   map[string][]flagValue
	hosts   []string
	opening []string
}

type flagValue struct{ on, ok bool }

// Flags that open the sandbox when true. Claude Code reads the second group
// from user and managed settings only.
var (
	openingFlags      = []string{"enableWeakerNestedSandbox", "enableWeakerNetworkIsolation"}
	openingOwnerFlags = []string{"allowAppleEvents", "allowNestedUserNamespaces", "allowNewRepositories"}
	// Keys that only restrict, report or locate the sandbox's own tools.
	sandboxNeutral    = []string{"ignoreViolations", "ripgrep", "bwrapPath", "socatPath", "credentials"}
	filesystemNeutral = []string{"denyWrite", "denyRead", "allowRead", "ask", "allowManagedReadPathsOnly"}
	networkNeutral    = []string{"deniedDomains", "tlsTerminate"}
)

func (b *builder) sandbox(t *target, scope model.Scope, nodes []*parse.Node, key func(string) string) {
	s := &sandbox{b: b, t: t, scope: scope, flags: map[string][]flagValue{}}
	seen := false
	for _, n := range nodes {
		if n.Kind == parse.Null {
			continue
		}
		seen = true
		if n.Kind != parse.Map {
			b.shape(t, n, "/sandbox", "map")
			s.flags["enabled"] = append(s.flags["enabled"], flagValue{})
			s.opening = append(s.opening, "sandbox")
			continue
		}
		s.read(n)
	}
	if !seen {
		return
	}
	s.write(key)
}

func (s *sandbox) read(m *parse.Node) {
	owner := s.scope == model.ScopeUser || s.scope == model.ScopeManaged
	for _, e := range m.Entries {
		k, n := e.Key, e.Value
		ptr := "/sandbox/" + parse.EscapePointer(k)
		switch {
		case n.Kind == parse.Null:
		case k == "enabled" || k == "autoAllowBashIfSandboxed" || k == "allowUnsandboxedCommands" || k == "failIfUnavailable":
			s.flag(k, n, ptr)
		case k == "excludedCommands":
			s.opening = append(s.opening, s.items(n, ptr, k)...)
		case slices.Contains(openingFlags, k) || slices.Contains(openingOwnerFlags, k):
			if s.on(n, ptr) && (owner || slices.Contains(openingFlags, k)) {
				s.opening = append(s.opening, k)
			}
		case k == "network":
			s.network(n, ptr)
		case k == "filesystem":
			s.filesystem(n, ptr)
		case !slices.Contains(sandboxNeutral, k):
			s.unknown(n, ptr, k)
		}
	}
}

func (s *sandbox) network(m *parse.Node, ptr string) {
	if m.Kind != parse.Map {
		s.b.shape(s.t, m, ptr, "map")
		s.opening = append(s.opening, "network")
		return
	}
	for _, e := range m.Entries {
		k, n := e.Key, e.Value
		at := ptr + "/" + parse.EscapePointer(k)
		switch {
		case n.Kind == parse.Null:
		case k == "allowedDomains":
			s.hosts = append(s.hosts, s.items(n, at, k)...)
		case k == "httpProxyPort" || k == "socksProxyPort":
			if n.Kind != parse.Number {
				s.b.shape(s.t, n, at, "number")
			}
			s.hosts = append(s.hosts, k+": "+oneLine(n.Value))
		case k == "allowUnixSockets" || k == "allowMachLookup":
			s.opening = append(s.opening, s.items(n, at, k)...)
		case k == "allowAllUnixSockets" || k == "allowLocalBinding":
			if s.on(n, at) {
				s.opening = append(s.opening, k)
			}
		case k == "strictAllowlist" || k == "allowManagedDomainsOnly":
			s.flag(k, n, at)
		case !slices.Contains(networkNeutral, k):
			s.unknown(n, at, "network."+k)
		}
	}
}

func (s *sandbox) filesystem(m *parse.Node, ptr string) {
	if m.Kind != parse.Map {
		s.b.shape(s.t, m, ptr, "map")
		s.opening = append(s.opening, "filesystem")
		return
	}
	for _, e := range m.Entries {
		k, n := e.Key, e.Value
		at := ptr + "/" + parse.EscapePointer(k)
		switch {
		case n.Kind == parse.Null:
		case k == "allowWrite":
			s.opening = append(s.opening, s.items(n, at, k)...)
		case k == "disabled":
			if s.on(n, at) && (s.scope == model.ScopeUser || s.scope == model.ScopeManaged) {
				s.opening = append(s.opening, "filesystem.disabled")
			}
		case !slices.Contains(filesystemNeutral, k):
			s.unknown(n, at, "filesystem."+k)
		}
	}
}

func (s *sandbox) flag(k string, n *parse.Node, ptr string) {
	on, ok := n.Truth()
	if !ok {
		s.b.shape(s.t, n, ptr, "boolean")
	}
	s.flags[k] = append(s.flags[k], flagValue{on, ok})
}

// on reads a flag that opens the sandbox: anything but false counts.
func (s *sandbox) on(n *parse.Node, ptr string) bool {
	if n.Kind != parse.Bool {
		s.b.shape(s.t, n, ptr, "boolean")
		return true
	}
	on, _ := n.Truth()
	return on
}

// items gives one line for each thing a list that opens the sandbox may hold,
// so that analysis can tell one added from those already there.
func (s *sandbox) items(n *parse.Node, ptr, name string) []string {
	if n.Kind != parse.List {
		s.b.shape(s.t, n, ptr, "list")
		return []string{name}
	}
	s.b.listOfStrings(s.t, n, ptr)
	var out []string
	for _, it := range n.Items {
		if v, ok := it.Str(); ok {
			out = append(out, name+": "+oneLine(v))
		} else {
			out = append(out, name)
		}
	}
	return out
}

func oneLine(v string) string { return strings.ReplaceAll(v, "\n", " ") }

func (s *sandbox) unknown(n *parse.Node, ptr, name string) {
	if s.t == s.b.targets[0] {
		s.b.res.Notes = append(s.b.res.Notes, model.Note{Rule: "MS-901", Reason: "unknown-sandbox-key", Source: s.b.src,
			Path: s.b.in.File.Path, Line: n.Line, Pointer: model.T(ptr)})
	}
	s.opening = append(s.opening, name)
}

func (s *sandbox) write(key func(string) string) {
	set := func(name, v string) { s.b.mode(s.t, key(name), v) }
	// any: one true or unreadable occurrence; all: every occurrence a plain true.
	anyOn := func(vs []flagValue) bool {
		return slices.ContainsFunc(vs, func(v flagValue) bool { return v.on || !v.ok })
	}
	allOn := func(vs []flagValue) bool {
		return !slices.ContainsFunc(vs, func(v flagValue) bool { return !v.on || !v.ok })
	}
	if vs := s.flags["enabled"]; len(vs) > 0 {
		switch {
		case allOn(vs):
			set(model.ModeSandboxEnabled, "true")
		case !anyOn(vs):
			set(model.ModeSandboxEnabled, "false")
		default:
			set(model.ModeSandboxEnabled, "unknown")
		}
	}
	text := func(b bool) string {
		if b {
			return "true"
		}
		return "false"
	}
	if vs := s.flags["autoAllowBashIfSandboxed"]; len(vs) > 0 {
		set(model.ModeSandboxAutoAllow, text(anyOn(vs)))
	}
	if vs := s.flags["allowUnsandboxedCommands"]; len(vs) > 0 {
		set(model.ModeSandboxRetry, text(anyOn(vs)))
	}
	if vs := s.flags["failIfUnavailable"]; len(vs) > 0 {
		set(model.ModeSandboxFailClosed, text(allOn(vs)))
	}
	if vs := s.flags["strictAllowlist"]; len(vs) > 0 && (s.scope == model.ScopeUser || s.scope == model.ScopeManaged) {
		set(model.ModeSandboxStrict, text(allOn(vs)))
	}
	if vs := s.flags["allowManagedDomainsOnly"]; len(vs) > 0 && s.scope == model.ScopeManaged {
		set(model.ModeSandboxManagedHosts, text(allOn(vs)))
	}
	if len(s.hosts) > 0 {
		set(model.ModeSandboxHosts, joinPlain(s.hosts))
	}
	if len(s.opening) > 0 {
		set(model.ModeSandboxOpenings, joinPlain(s.opening))
	}
}

// joinPlain makes one mode value of names from a file, leaving out a secret.
func joinPlain(list []string) string {
	var out []string
	for _, v := range list {
		if _, secret := mcpconf.FindPlaceholder(v); !secret {
			out = append(out, v)
		} else {
			out = append(out, "redacted")
		}
	}
	return strings.Join(out, "\n")
}
