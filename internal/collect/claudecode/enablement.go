package claudecode

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// pluginRoot is the directory a plugin loads from, and where it came from.
type pluginRoot struct {
	dir    string
	origin string // cache, synced or skills; "" for a layout Claude Code gives no switch
	market string
	entry  string // the directory's name for the plugin
}

const (
	originCache  = "cache"
	originSynced = "synced"
	originSkills = "skills"
)

// pluginMarks are the folders plugins load from and how many names below each
// make a plugin's directory.
var pluginMarks = []struct {
	mark, origin string
	depth        int
}{
	{"/.claude/plugins/cache/", originCache, 3},
	{"/.claude/plugins/synced/", originSynced, 1},
	{"/.claude/skills/", originSkills, 1},
}

// rootOf finds the plugin directory a path lies in.
func rootOf(p string) (pluginRoot, bool) {
	p = cleanPath(p)
	for _, m := range pluginMarks {
		i := strings.Index(p, m.mark)
		if i < 0 {
			continue
		}
		segs := strings.Split(p[i+len(m.mark):], "/")
		if len(segs) <= m.depth {
			continue
		}
		r := pluginRoot{dir: p[:i+len(m.mark)] + strings.Join(segs[:m.depth], "/"), origin: m.origin, entry: segs[0]}
		switch m.origin {
		case originCache:
			r.market, r.entry = segs[0], segs[1]
		case originSynced:
			r.market = "synced"
		case originSkills:
			r.market = "skills-dir"
		}
		return r, true
	}
	return pluginRoot{}, false
}

// enablement is what the settings files say about one plugin.
type enablement struct {
	managed, user  *bool
	project, local map[string]*bool
	// userSeen: the user's settings were read; unknown: a file that applies
	// could not be read in full.
	userSeen, unknown bool
}

// enablementOf reads enabledPlugins for a plugin from every settings file that
// applies to the user. Anything but a plain false is on.
func (b *builder) enablementOf(t *target, key string) enablement {
	e := enablement{project: map[string]*bool{}, local: map[string]*bool{}}
	for _, r := range b.in.Related {
		if r.File.Kind != KindSettings {
			continue
		}
		scope := model.Scope(r.File.Scope)
		if scope != model.ScopeManaged && r.File.User.Raw() != t.user {
			continue
		}
		tree := b.treeOf(r)
		if tree == nil || tree.Root.Kind != parse.Map {
			e.unknown = true
			continue
		}
		e.userSeen = e.userSeen || scope == model.ScopeUser
		var says *bool
		set := func(on bool) {
			if says == nil || on {
				says = &on
			}
		}
		for _, n := range tree.Root.All("enabledPlugins") {
			switch n.Kind {
			case parse.Map:
				for _, v := range n.All(key) {
					on, ok := v.Truth()
					set(on || !ok)
				}
			case parse.List:
				for _, it := range n.Items {
					if s, ok := it.Str(); ok && s == key {
						set(true)
					}
				}
			case parse.Null:
			default:
				e.unknown = true
			}
		}
		if says == nil {
			continue
		}
		switch scope {
		case model.ScopeManaged:
			e.managed = says
		case model.ScopeUser:
			e.user = says
		case model.ScopeProject:
			e.project[fileProject(r.File, t.user)] = says
		case model.ScopeLocal:
			e.local[fileProject(r.File, t.user)] = says
		}
	}
	return e
}

func first(vs ...*bool) *bool {
	for _, v := range vs {
		if v != nil {
			return v
		}
	}
	return nil
}

// loadsIn lists the contexts a plugin loads in ("" is the user context, which
// reaches every project); none when it is off. Where what the settings say
// cannot be told, it loads.
func (b *builder) loadsIn(t *target, r pluginRoot, manifest *parse.Node) []string {
	own := ""
	if s := b.scope(); s == model.ScopeProject || s == model.ScopeLocal {
		own = b.project(t)
	}
	if r.origin == "" {
		return []string{own}
	}
	// An installed plugin goes by its folder, the others by their manifest's
	// name. Written twice, either may be the one Claude Code uses.
	var names []string
	if r.origin != originCache {
		for _, n := range manifest.All("name") {
			if v := strings.TrimSpace(str(n)); v != "" {
				names = append(names, v)
			}
		}
	}
	if len(names) == 0 {
		names = []string{r.entry}
	}
	var out []string
	for _, name := range names {
		for _, p := range b.loadsAs(t, r, manifest, name+"@"+r.market, own) {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return out
}

// loadsAs is loadsIn for one ID the plugin may go by.
func (b *builder) loadsAs(t *target, r pluginRoot, manifest *parse.Node, id, own string) []string {
	e := b.enablementOf(t, id)
	// A plugin with no entry: a skills directory follows its manifest, a synced
	// one loads, and an installed one stays off.
	byDefault := r.origin == originSynced
	switch r.origin {
	case originSkills:
		defaults := manifest.All("defaultEnabled")
		byDefault = len(defaults) == 0 || slices.ContainsFunc(defaults, func(n *parse.Node) bool {
			on, ok := n.Truth()
			return on || !ok
		})
	case originCache:
		byDefault = !e.userSeen
	}
	if own != "" {
		if v := first(e.managed, e.local[own], e.project[own], e.user); (v == nil && byDefault) || (v != nil && *v) || e.unknown {
			return []string{own}
		}
		return nil
	}
	if e.managed != nil {
		if *e.managed || e.unknown {
			return []string{""}
		}
		return nil
	}
	if (e.user != nil && *e.user) || (e.user == nil && byDefault) || e.unknown {
		return []string{""}
	}
	var out []string
	for _, m := range []map[string]*bool{e.local, e.project} {
		for p := range m {
			if v := first(e.local[p], e.project[p]); *v && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (b *builder) notEnabled(r pluginRoot) {
	b.res.Notes = append(b.res.Notes, model.Note{Reason: "plugin-not-enabled", Source: b.src, Path: b.in.File.Path,
		Message: model.T(r.entry)})
}
