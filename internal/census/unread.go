package census

import (
	"iter"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/redact"
)

// gaps are the places one host's or repository's inputs say were not fully read.
type gaps struct {
	all      bool                // anything that no record shows was read
	projects bool                // any project
	refused  bool                // records of a place that was read
	rules    bool                // rule and instruction files that were not read
	scanned  bool                // rule and instruction files, even those scanned for hidden text
	under    set                 // folders, and files that were not collected
	places   map[ruleSet]*places // rule files past a limit
	matches  map[string][]string // folder to the patterns with too many matches
	parts    map[string]set      // file to the pointers not read; "" is all of it
	listed   set                 // files that list projects, some of which were left out

	read         set // every path a record shows was read
	instructions set // every rule and instruction file read
}

type set map[string]bool

// ruleSet names the rule files of a tool, or of any, below a root of the
// allowlist, or below any.
type ruleSet struct{ tool, root string }

type places struct {
	entries []catalog.AllowEntry // the rule files; none for every file
	under   set                  // the folders they were left out of
}

// A bundle can hold a thousand notes of limits, and a census many findings, so
// what the notes say is looked up by folder.
func newGaps() *gaps {
	return &gaps{under: set{}, places: map[ruleSet]*places{}, matches: map[string][]string{}, parts: map[string]set{},
		listed: set{},
		read:   set{}, instructions: set{}}
}

// aside are the notes at a file's path that are not about reading that file.
var aside = []string{"collection-note", "context-without-agent", "reference-outside-plugin", "referenced-file-not-read", "about-elsewhere",
	"jetbrains-mcp-not-read", "plugin-contents-not-read"}

// unseen answers whether what the new census no longer shows was looked for.
type unseen struct {
	old, now *Snapshot
	oldIdx   map[model.ID]model.Record
	owners   map[model.ID][]model.ID // record to the hosts that had it
	had      map[string][]model.ID   // instruction path to the hosts that listed it
	gaps     map[model.ID]*gaps      // only the hosts with a place not read
}

func newUnseen(old, now *Snapshot, oldIdx, nowIdx map[model.ID]model.Record) *unseen {
	u := &unseen{old: old, now: now, oldIdx: oldIdx, owners: map[model.ID][]model.ID{}, had: map[string][]model.ID{}, gaps: map[model.ID]*gaps{}}
	for _, in := range now.Inputs {
		if in.Stale {
			continue
		}
		g := u.gaps[in.Host]
		if g == nil {
			g = newGaps()
		}
		g.add(in)
		if g.any() {
			u.gaps[in.Host] = g
		}
	}
	if len(u.gaps) == 0 {
		return u
	}
	for _, in := range old.Inputs {
		for _, id := range in.Records {
			u.owners[id] = append(u.owners[id], in.Host)
		}
		for _, f := range in.Instructions {
			u.had[f.Path.Raw()] = append(u.had[f.Path.Raw()], in.Host)
		}
	}
	// A source of two hosts does not say which of them read which path.
	sources := map[model.ID]model.ID{}
	shared := map[model.ID]bool{}
	for _, in := range now.Inputs {
		for _, id := range in.Records {
			if id.Kind() != model.KindSource {
				continue
			}
			if h, ok := sources[id]; ok && h != in.Host {
				shared[id] = true
			}
			sources[id] = in.Host
		}
		if g := u.gaps[in.Host]; g != nil {
			for _, f := range in.ReadFiles {
				g.read[slashed(f.Raw())] = true
			}
			for _, f := range in.Instructions {
				g.instructions[slashed(f.Path.Raw())] = true
				g.read[slashed(f.Path.Raw())] = true
			}
		}
	}
	for _, r := range nowIdx {
		// The stand-in of a file that was not read has no digest.
		if s, ok := r.(*model.Source); ok && s.SHA256 == "" {
			continue
		}
		for _, e := range r.Rec().Evidence {
			if g := u.gaps[sources[e.Source]]; g != nil && !shared[e.Source] {
				g.read[slashed(e.Path.Raw())] = true
			}
		}
	}
	return u
}

func (g *gaps) any() bool {
	return g.all || g.projects || g.refused || g.rules || g.scanned || len(g.under)+len(g.places)+len(g.matches)+len(g.parts)+len(g.listed) > 0
}

// add takes in what one input says it did not read.
func (g *gaps) add(in Input) {
	g.refused = g.refused || in.Refused > 0
	// The import of an account or a network refuses a file past a limit, and its
	// notes are about one field of a row.
	if in.SaaS != "" || in.LowCode != "" || in.Network != "" || in.Cloud != nil {
		return
	}
	for _, n := range in.Notes {
		p, pointer, text := folded(n.Path.Raw()), n.Pointer.Raw(), n.Message.Raw()
		switch {
		case n.Rule == "MS-902" && n.Reason == "collection-note":
			g.remark(text)
		case n.Rule == "MS-902" && (n.Reason == "file-not-collected" || n.Reason == "dropped-at-import"):
			g.all = g.all || strings.HasPrefix(text, "too-many")
			g.skipped(p)
		case n.Rule == "MS-902" && strings.HasSuffix(text, " are not listed"):
			switch {
			case strings.Contains(text, " more rule files past a limit "):
				g.scanned = true
			case strings.Contains(text, " more rule files "):
				g.rules = true
			default:
				g.all = true
			}
			g.part(p, pointer)
		case slices.Contains(aside, n.Reason):
		case n.Rule == "MS-902" && n.Reason == "projects-left-out":
			g.listed[p] = true
		case n.Rule == "MS-900", n.Rule == "MS-902", n.Rule == "MS-901" && pointer != "":
			g.all = g.all || n.Rule == "MS-902" && strings.HasPrefix(text, "more than ")
			g.part(p, pointer)
			g.projects = g.projects || pointer == "" && listsProjects(p)
		}
	}
}

// remark reads what a collector wrote in notes.txt. A limit it does not know
// counts for all of the input.
func (g *gaps) remark(text string) {
	if strings.Contains(text, redact.PlaceholderPrefix) {
		g.all = true
		return
	}
	limit, ok := strings.CutPrefix(text, "too-many ")
	if !ok {
		if strings.HasPrefix(text, "too-many") || strings.HasPrefix(text, "the bundle holds at most ") {
			g.all = true
		} else if reason, p, ok := strings.Cut(text, ": "); ok && !strings.Contains(reason, " ") {
			g.skipped(folded(p))
		}
		return
	}
	if rest, ok := strings.CutPrefix(limit, "rule or instruction files of "); ok {
		tool, where, ok := strings.Cut(rest, " under ")
		if i := strings.LastIndex(where, ": only the first "); ok && i >= 0 {
			g.place(tool, folded(where[:i]))
			return
		}
	}
	if rest, ok := strings.CutPrefix(limit, "matches of "); ok {
		pattern, rest, ok := strings.Cut(rest, ": only the first ")
		_, where, found := strings.Cut(rest, " under ")
		if where, read := strings.CutSuffix(where, " were read"); ok && found && read {
			g.match(folded(where), strings.ToLower(pattern))
			return
		}
	}
	if rest, ok := strings.CutPrefix(limit, "keys in "); ok {
		if i := strings.LastIndex(rest, ": only the first "); i >= 0 {
			p := folded(rest[:i])
			g.part(p, "")
			return
		}
	}
	switch {
	case strings.HasPrefix(limit, "projects in "):
		g.projects = true
	case strings.HasPrefix(limit, "rule or instruction files were left out to name: "): // each place has a remark
	default:
		g.all = true
	}
}

func (g *gaps) part(p, pointer string) {
	if g.parts[p] == nil {
		g.parts[p] = set{}
	}
	g.parts[p][pointer] = true
}

func (g *gaps) place(tool, where string) {
	at := ruleSet{tool: tool, root: catalog.RootProject}
	switch {
	case where == "":
		at.root = ""
	case strings.HasPrefix(where, "~"):
		at.root = catalog.RootHome
	case where == "/" || strings.HasSuffix(where, ":"):
		at.root = catalog.RootFixed
	}
	rules := ruleEntries(at)
	if len(rules) == 0 {
		at = ruleSet{tool: "?"} // a tool this build has no rule files of
	}
	if g.places[at] == nil {
		g.places[at] = &places{entries: rules, under: set{}}
	}
	g.places[at].under[where] = true
}

// match takes a pattern with too many matches. One the allowlist does not have
// counts for the whole folder.
func (g *gaps) match(where, pattern string) {
	if !slices.ContainsFunc(entries(), func(e catalog.AllowEntry) bool { return e.Path == pattern }) {
		g.under[where] = true
	} else if !slices.Contains(g.matches[where], pattern) {
		g.matches[where] = append(g.matches[where], pattern)
	}
}

func (g *gaps) skipped(p string) {
	g.under[p] = true
	home := strings.HasPrefix(p, "~") && !strings.Contains(p, "/")
	g.projects = g.projects || home || listsProjects(p)
}

func listsProjects(p string) bool { return strings.HasSuffix(p, "/.claude.json") }

// record reports whether a record the new census does not have may still be there.
func (u *unseen) record(r model.Record) bool {
	if len(u.gaps) == 0 {
		return false
	}
	return u.missed(u.owners[r.RecordID()], r.Rec().Evidence, false)
}

// finding reports whether a finding the new census does not have may still hold.
func (u *unseen) finding(f model.Finding, subjectGone bool) bool {
	if len(u.gaps) == 0 {
		return false
	}
	// Files of one text are one record, whichever hosts and paths had it; a
	// finding about the text is about its own path.
	if s, ok := u.oldIdx[f.Subject].(*model.Source); ok && s.SHA256 != "" {
		var hosts []model.ID
		for _, e := range f.Evidence {
			hosts = append(hosts, u.had[e.Path.Raw()]...)
		}
		if len(hosts) > 0 {
			return u.missed(hosts, f.Evidence, false)
		}
	}
	ev := slices.Clone(f.Evidence)
	if s := u.oldIdx[f.Subject]; s != nil && (subjectGone || len(ev) == 0) {
		for _, e := range s.Rec().Evidence {
			// The whole file says less than the part of it the finding names.
			if e.Pointer.Raw() != "" || !slices.ContainsFunc(f.Evidence, func(at model.Evidence) bool { return at.Path.Raw() == e.Path.Raw() }) {
				ev = append(ev, e)
			}
		}
	}
	// Every project entry that grants something was read, so a grant that
	// one held and no census shows is gone.
	grant := slices.ContainsFunc(f.Evidence, func(e model.Evidence) bool { return strings.HasPrefix(e.Pointer.Raw(), "/projects/") })
	return u.missed(u.owners[f.Subject], ev, grant)
}

func (u *unseen) missed(hosts []model.ID, ev []model.Evidence, grant bool) bool {
	hosts = slices.Clone(hosts)
	// Identical files share one source, so its owners may be other machines.
	if len(hosts) == 0 {
		for _, e := range ev {
			hosts = append(hosts, u.owners[e.Source]...)
		}
	}
	slices.Sort(hosts)
	for _, h := range slices.Compact(hosts) {
		g := u.gaps[h]
		if g == nil {
			continue
		}
		if g.refused || len(ev) == 0 {
			return true
		}
		for _, e := range ev {
			if g.holds(e) || !grant && g.holdsEntry(e) {
				return true
			}
		}
	}
	return false
}

// holdsEntry reports evidence that may be of a project entry left unread.
func (g *gaps) holdsEntry(e model.Evidence) bool {
	at := e.Pointer.Raw()
	return (at == "" || strings.HasPrefix(at, "/projects/")) && g.listed[strings.ToLower(oneLine(slashed(e.Path.Raw())))]
}

func (g *gaps) holds(e model.Evidence) bool {
	exact := slashed(e.Path.Raw())
	p := strings.ToLower(oneLine(exact))
	if parts := g.parts[p]; len(parts) > 0 {
		if at := e.Pointer.Raw(); at == "" || parts[""] || parts.holds(at) {
			return true
		}
	}
	if p == "manifest.json" || p == "notes.txt" {
		return false
	}
	if (g.scanned || g.rules && !g.instructions[exact]) && named(anyRule(), p) {
		return true
	}
	if !g.instructions[exact] {
		for _, at := range g.places {
			if (len(at.entries) == 0 || named(at.entries, p)) && at.under.holds(p) {
				return true
			}
		}
	}
	if g.read[exact] {
		return false
	}
	return g.all || g.projects && projectPath(p) || g.under.holds(p) || g.matched(p)
}

func (g *gaps) matched(p string) bool {
	if len(g.matches) == 0 {
		return false
	}
	for dir := range above(p) {
		rel := p
		if dir != "." {
			rel = strings.TrimPrefix(p[len(dir):], "/")
		}
		if slices.ContainsFunc(g.matches[dir], func(pattern string) bool { return within(pattern, rel) }) {
			return true
		}
	}
	return false
}

// holds reports whether p or a folder it is in is in the set.
func (s set) holds(p string) bool {
	if len(s) == 0 {
		return false
	}
	for dir := range above(p) {
		if s[dir] {
			return true
		}
	}
	return false
}

// above yields p and every folder it is in.
func above(p string) iter.Seq[string] {
	return func(yield func(string) bool) {
		if !yield(".") || !yield(p) || strings.HasPrefix(p, "/") && !yield("/") {
			return
		}
		for i := range len(p) {
			if p[i] == '/' && !yield(p[:i]) {
				return
			}
		}
	}
}

func slashed(p string) string { return strings.ReplaceAll(p, `\`, "/") }

func oneLine(p string) string { return strings.NewReplacer("\n", "?", "\r", "?").Replace(p) }

// folded is a path as the notes write it, in one case: a limit may cover more
// than it says, never less.
func folded(p string) string {
	if p == "" {
		return ""
	}
	return strings.ToLower(oneLine(path.Clean(slashed(p))))
}

// within reports that rel matches pattern, or is a folder above or a file
// below what it matches.
func within(pattern, rel string) bool {
	ps := strings.Split(pattern, "/")
	rs := strings.SplitN(rel, "/", len(ps)+1)
	for i := range min(len(ps), len(rs)) {
		if ok, err := path.Match(ps[i], rs[i]); err == nil && !ok {
			return false
		}
	}
	return true
}

// entries is the allowlist with its paths in lower case.
var entries = sync.OnceValue(func() []catalog.AllowEntry {
	rules, err := catalog.AllowlistRules()
	if err != nil {
		return nil
	}
	out := slices.Clone(rules.Entries)
	for i := range out {
		out[i].Path = strings.ToLower(out[i].Path)
	}
	return out
})

// ruleEntries are the entries of a set's rule and instruction files.
func ruleEntries(at ruleSet) []catalog.AllowEntry {
	var out []catalog.AllowEntry
	for _, e := range entries() {
		tool, what, _ := strings.Cut(e.Kind, "/")
		if (what == "rules" || what == "instructions" || what == "hints") && (at.tool == "" || tool == at.tool) && (at.root == "" || e.Root == at.root) {
			out = append(out, e)
		}
	}
	return out
}

var anyRule = sync.OnceValue(func() []catalog.AllowEntry { return ruleEntries(ruleSet{}) })

var fixed = sync.OnceValue(func() []catalog.AllowEntry {
	return slices.DeleteFunc(slices.Clone(entries()), func(e catalog.AllowEntry) bool { return e.Root != catalog.RootFixed })
})

// named reports that p ends with the path of an entry, or is a fixed one.
func named(list []catalog.AllowEntry, p string) bool {
	return slices.ContainsFunc(list, func(e catalog.AllowEntry) bool {
		n := strings.Count(e.Path, "/")
		if e.Root == catalog.RootFixed {
			return strings.Count(p, "/") == n && e.Match(p)
		}
		at := len(p)
		for range n + 1 {
			if at = strings.LastIndexByte(p[:max(at, 0)], '/'); at < 0 {
				return false
			}
		}
		return e.Match(p[at+1:])
	})
}

// projectPath reports an absolute path that is not one of the system's.
func projectPath(p string) bool {
	return (strings.HasPrefix(p, "/") || len(p) > 2 && p[1] == ':') && !named(fixed(), p)
}

// readFiles lists what an input that left something unread did read: a merged
// record cannot say which machine a shared file's path was read on.
func readFiles(in Input, own []model.Record) []model.Text {
	g := newGaps()
	g.add(in)
	if !g.any() {
		return nil
	}
	var out []model.Text
	for _, r := range own {
		if s, ok := r.(*model.Source); ok && s.SHA256 != "" {
			out = append(out, s.Path)
		}
	}
	slices.SortFunc(out, func(a, b model.Text) int { return strings.Compare(a.Raw(), b.Raw()) })
	return out
}
