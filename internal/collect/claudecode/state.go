package claudecode

import (
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// knownVersion is the newest state-file version this collector was written
// against (major, minor). A newer file with keys it does not know raises
// MS-901.
var knownVersion = [2]int{2, 1}

// serverKeys are the keys of a server entry this collector knows.
var serverKeys = []string{"type", "command", "args", "env", "url", "headers", "headersHelper", "oauth", "timeout", "cwd"}

// projectKeys are the project-entry keys that matter; the rest are usage
// counters and caches, which are not noted.
var projectKeys = []string{"mcpServers", "enabledMcpjsonServers", "disabledMcpjsonServers", "disabledMcpServers",
	"allowedTools", "hasTrustDialogAccepted", "mcpContextUris"}

// state reads ~/.claude.json: the user's servers, and per project its
// servers, its approved tools and which .mcp.json servers it enabled.
func (b *builder) state() {
	root := b.parseJSON()
	if root == nil || root.Kind != parse.Map {
		return
	}
	newer := newerThanKnown(str(root.Get("lastReleaseNotesSeen")))
	cut, over := 0, 0
	for _, t := range b.targets {
		read, left, granting := collect.CapProjects(b.in, t.user, listedProjects(root, t.user))
		cut, over = max(cut, left), max(over, granting)
		if v := str(root.Get("lastReleaseNotesSeen")); v != "" {
			t.agent.ToolVersion = model.T(v)
		}
		uc := b.ctx(t, "")
		f := b.filterFor(t, "")
		for _, m := range root.All("mcpServers") {
			es := b.read(t, m, "/mcpServers")
			b.addServers(t, uc, es, f.allows)
			b.serverKeyNotes(t, m, "/mcpServers", newer)
		}
		// Every user-scope server is in this file: what it lists is all there is,
		// unless a filter that applies could not be read.
		if !f.malformed {
			t.agent.Modes[model.ModeMcpState+"@"+string(uc.ID)] = model.T("known")
		}

		for _, projects := range root.All("projects") {
			if projects.Kind != parse.Map {
				b.shape(t, projects, "/projects", "map")
				continue
			}
			for _, pe := range projects.Entries {
				if read[collect.ProjectKey(pe.Key, t.user)] {
					b.stateProject(t, projects, pe, newer)
				}
			}
		}
	}
	if cut > 0 {
		b.res.Notes = append(b.res.Notes, collect.ProjectsLeftOut(b.in, cut, over))
	}
}

// Grants reports that a project entry gives the agent a server or an approval.
func Grants(entry *parse.Node) bool {
	for _, k := range []string{"mcpServers", "allowedTools", "enabledMcpjsonServers"} {
		for _, n := range entry.All(k) {
			if !(n.Kind == parse.Null || n.Kind == parse.Map && len(n.Entries) == 0 || n.Kind == parse.List && len(n.Items) == 0) {
				return true
			}
		}
	}
	return slices.ContainsFunc(entry.All(model.ModeEnableAllProjectMcp), truthyNode)
}

// listedProjects are the state file's projects, and whether each has a server
// or an approval.
func listedProjects(root *parse.Node, user string) []collect.Listed {
	var out []collect.Listed
	for _, projects := range root.All("projects") {
		if projects.Kind != parse.Map {
			continue
		}
		for _, pe := range projects.Entries {
			out = append(out, collect.Listed{Key: collect.ProjectKey(pe.Key, user), Telling: Grants(pe.Value)})
		}
	}
	return out
}

func (b *builder) stateProject(t *target, projects *parse.Node, pe parse.Entry, newer bool) {
	key := collect.ProjectKey(pe.Key, t.user)
	c := b.ctx(t, key)
	f := b.filterFor(t, key)
	if projects.Ambiguous(pe.Key) {
		c.Ambiguous = true
	}
	p := pe.Value
	base := "/projects/" + parse.EscapePointer(pe.Key)
	if p == nil || p.Kind != parse.Map {
		b.shape(t, p, base, "map")
		return
	}
	for _, k := range []string{"enabledMcpjsonServers", "disabledMcpjsonServers", "disabledMcpServers"} {
		for _, n := range p.All(k) {
			b.listOfStrings(t, n, base+"/"+k)
		}
	}
	disabled := names(p.All("disabledMcpServers"))
	for _, m := range p.All("mcpServers") {
		es := b.read(t, m, base+"/mcpServers")
		b.addServers(t, c, es, func(e mcpconf.Entry) bool { return f.allows(e) && !slices.Contains(disabled, e.Name) })
		if t == b.targets[0] {
			b.serverKeyNotes(t, m, base+"/mcpServers", newer)
		}
	}
	for _, list := range p.All("allowedTools") {
		if list.Kind != parse.List {
			b.shape(t, list, base+"/allowedTools", "list")
			continue
		}
		for i, it := range list.Items {
			if rule, ok := it.Str(); !ok {
				b.shape(t, it, base+"/allowedTools/"+itoa(i), "string")
			} else {
				// Tools approved with "always allow" are kept per project: local scope.
				b.permission(t, c, model.ScopeLocal, model.DecisionAllow, rule, b.in.File.Path.Raw()+"#"+base,
					base+"/allowedTools/"+strconv.Itoa(i), it.Line, false)
			}
		}
	}
	if p.Kind == parse.Map && t == b.targets[0] {
		var ks []model.Text
		for _, k := range p.Keys() {
			if !slices.Contains(projectKeys, k) && !volatileKey(k) {
				ks = append(ks, model.T(k))
			}
		}
		if len(ks) > 0 {
			b.res.Notes = append(b.res.Notes, model.Note{Rule: rule901(newer), Reason: collect.ReasonUnknownKeys,
				Source: b.src, Path: b.in.File.Path, Line: p.Line, Pointer: model.T(base), Keys: ks})
		}
	}
	// With the related files given, a project with no .mcp.json among them has
	// only the servers above; one with a .mcp.json is decided there.
	if b.in.Related != nil && !f.malformed && !hasProjectMCP(b.in, key, t.user) {
		t.agent.Modes[model.ModeMcpState+"@"+string(c.ID)] = model.T("known")
	}
}

// volatileKey is a counter, cache or flag Claude Code keeps per project.
func volatileKey(k string) bool {
	for _, p := range []string{"last", "has", "example", "react", "silent", "project"} {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

func (b *builder) serverKeyNotes(t *target, m *parse.Node, base string, newer bool) {
	if m == nil || m.Kind != parse.Map || t != b.targets[0] {
		return
	}
	for _, e := range m.Entries {
		if e.Value.Kind == parse.Map {
			b.unknownKeys(e.Value, base+"/"+parse.EscapePointer(e.Key), serverKeys, rule901(newer))
		}
	}
}

func rule901(newer bool) string {
	if newer {
		return "MS-901"
	}
	return ""
}

// newerThanKnown compares "major.minor.patch" with knownVersion.
func newerThanKnown(v string) bool {
	parts := strings.SplitN(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".", 3)
	if len(parts) < 2 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return maj > knownVersion[0] || (maj == knownVersion[0] && minor > knownVersion[1])
}

func names(ns []*parse.Node) []string {
	var out []string
	for _, n := range ns {
		out = append(out, mcpconf.StrList(n)...)
	}
	return out
}

func hasProjectMCP(in collect.Input, project, user string) bool {
	for _, r := range in.Related {
		if r.File.Kind == KindMCP && fileProject(r.File, user) == project {
			return true
		}
	}
	return false
}

// projectMCP reads <project>/.mcp.json. Its servers run only once enabled:
// by name in the state file or settings, or all at once by
// enableAllProjectMcpServers; a disabled name wins. When every server's
// state was seen, the context's servers are known.
func (b *builder) projectMCP() {
	root := b.parseJSON()
	if root == nil || root.Kind != parse.Map {
		return
	}
	for _, t := range b.targets {
		c := b.ctx(t, b.project(t))
		f := b.filterFor(t, c.Project.Raw())
		d := b.decisions(t, c)
		decided := true
		for _, m := range root.All("mcpServers") {
			es := b.read(t, m, "/mcpServers")
			for _, e := range es {
				if _, ok := d.of(e.Name); !ok {
					decided = false
				}
			}
			b.addServers(t, c, es, func(e mcpconf.Entry) bool { on, _ := d.of(e.Name); return on && f.allows(e) })
			b.serverKeyNotes(t, m, "/mcpServers", false)
		}
		if d.seen && decided && !f.malformed {
			t.agent.Modes[model.ModeMcpState+"@"+string(c.ID)] = model.T("known")
		}
	}
	b.unknownKeys(root, "", []string{"mcpServers"}, "")
}

// decision is what the related files say about a project's .mcp.json servers.
type decision struct {
	seen              bool // a state file or settings for this project were among the related files
	all               bool // enableAllProjectMcpServers
	enabled, disabled []string
}

func (d decision) of(name string) (on, decided bool) {
	switch {
	case slices.Contains(d.disabled, name):
		return false, true
	case d.all || slices.Contains(d.enabled, name):
		return true, true
	}
	return false, false
}

func (b *builder) decisions(t *target, c *model.Context) decision {
	var d decision
	project := c.Project.Raw()
	for _, r := range b.in.Related {
		if u := r.File.User.Raw(); u != "" && u != t.user {
			continue
		}
		tree := b.treeOf(r)
		if tree == nil {
			continue
		}
		var nodes []*parse.Node
		switch {
		case r.File.Kind == KindState:
			for _, ps := range tree.Root.All("projects") {
				if ps.Kind != parse.Map {
					continue
				}
				for _, e := range ps.Entries {
					if collect.ProjectKey(e.Key, t.user) == project {
						nodes = append(nodes, e.Value)
					}
				}
			}
			d.seen = true
		case r.File.Kind == KindSettings:
			switch r.File.Scope {
			case string(model.ScopeProject), string(model.ScopeLocal):
				if fileProject(r.File, t.user) != project {
					continue
				}
			}
			nodes = append(nodes, tree.Root)
		}
		for _, n := range nodes {
			d.enabled = append(d.enabled, names(n.All("enabledMcpjsonServers"))...)
			d.disabled = append(d.disabled, names(n.All("disabledMcpjsonServers"))...)
			for _, a := range n.All(model.ModeEnableAllProjectMcp) {
				if truthyNode(a) {
					d.all = true
				}
			}
		}
	}
	return d
}

// managedMCP reads managed-mcp.json: servers the administrator gives every
// user; they run in every context.
func (b *builder) managedMCP() {
	root := b.parseJSON()
	if root == nil || root.Kind != parse.Map {
		return
	}
	for _, t := range b.targets {
		uc := b.ctx(t, "")
		f := b.filterFor(t, "")
		for _, m := range root.All("mcpServers") {
			b.addServers(t, uc, b.read(t, m, "/mcpServers"), f.allows)
			b.serverKeyNotes(t, m, "/mcpServers", false)
		}
	}
	b.unknownKeys(root, "", []string{"mcpServers"}, "")
}
