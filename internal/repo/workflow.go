package repo

import (
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// ref is where something sits in a file.
type ref struct {
	line int
	ptr  string
}

type event struct {
	name string
	ref
	from *workflow // set when the event belongs to a workflow a workflow_run follows
}

// perm is one written permissions value, as a ci_permissions mode value.
type perm struct {
	text string
	ref
	set bool // written in the file, not the default
}

type cond struct {
	text string
	ref
}

type workflow struct {
	f         *File
	src       model.ID
	name      string
	root      *parse.Node
	events    []event
	upstream  []string // the workflows a workflow_run trigger follows
	perms     []perm   // every value written; more than one when a key repeats
	jobs      []*job
	ambiguous bool
}

type job struct {
	wf    *workflow
	id    string
	label string
	ref
	node  *parse.Node
	perms []perm
	ifs   []cond
	calls string // the local reusable workflow the job calls
	callRef
}

type callRef struct {
	uses    string
	usesRef ref
}

// entries reads every entry of map n named key, compared without case so an
// odd-case key is not missed; a repeated key gives every value.
func entries(n *parse.Node, key string) []parse.Entry {
	if n == nil || n.Kind != parse.Map {
		return nil
	}
	var out []parse.Entry
	for _, e := range n.Entries {
		if strings.EqualFold(strings.TrimSpace(e.Key), key) {
			out = append(out, e)
		}
	}
	return out
}

func scalar(n *parse.Node) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.Kind {
	case parse.String, parse.Number, parse.Bool:
		return n.Value, true
	}
	return "", false
}

func ptrJoin(base, key string) string { return base + "/" + parse.EscapePointer(key) }

func (s *scanner) readWorkflow(f *File) *workflow {
	t, src := s.parsed(f, parse.YAML, parse.WorkflowLimits(s.in.Clock))
	if t == nil || t.Root == nil || t.Root.Kind != parse.Map {
		return nil
	}
	w := &workflow{f: f, src: src, root: t.Root}
	for _, n := range t.Notes {
		if n.Reason == parse.NoteDuplicateKey {
			w.ambiguous = true
		}
	}
	for _, e := range entries(t.Root, "name") {
		if v, ok := scalar(e.Value); ok {
			w.name = strings.TrimSpace(v)
		}
	}
	for _, e := range entries(t.Root, "on") {
		w.readOn(e)
	}
	for _, e := range entries(t.Root, "permissions") {
		w.perms = append(w.perms, readPerm(e.Value, ref{e.Line, ptrJoin("", e.Key)}))
	}
	ids := map[string]int{}
	for _, je := range entries(t.Root, "jobs") {
		if je.Value == nil || je.Value.Kind != parse.Map {
			continue
		}
		for _, e := range je.Value.Entries {
			ids[e.Key]++
			label := f.Path + "#" + e.Key
			if n := ids[e.Key]; n > 1 {
				label += "~" + strconv.Itoa(n)
			}
			w.jobs = append(w.jobs, w.readJob(e, ptrJoin(ptrJoin("", je.Key), e.Key), label))
		}
	}
	return w
}

func (w *workflow) addEvent(name string, r ref) {
	name = strings.ToLower(oneLine(name))
	if name == "" || slices.ContainsFunc(w.events, func(e event) bool { return e.name == name }) {
		return
	}
	w.events = append(w.events, event{name: name, ref: r})
}

func (w *workflow) readOn(e parse.Entry) {
	base := ptrJoin("", e.Key)
	n := e.Value
	switch {
	case n == nil:
	case n.Kind == parse.List:
		for i, it := range n.Items {
			if v, ok := scalar(it); ok {
				w.addEvent(v, ref{it.Line, base + "/" + strconv.Itoa(i)})
			}
		}
	case n.Kind == parse.Map:
		for _, ev := range n.Entries {
			w.addEvent(ev.Key, ref{ev.Line, ptrJoin(base, ev.Key)})
			if !strings.EqualFold(strings.TrimSpace(ev.Key), "workflow_run") {
				continue
			}
			for _, we := range entries(ev.Value, "workflows") {
				w.upstream = append(w.upstream, strs(we.Value)...)
			}
		}
	default:
		if v, ok := scalar(n); ok {
			w.addEvent(v, ref{n.Line, base})
		}
	}
}

// strs reads a string or a list of strings.
func strs(n *parse.Node) []string {
	if v, ok := scalar(n); ok {
		return []string{strings.TrimSpace(v)}
	}
	var out []string
	if n != nil && n.Kind == parse.List {
		for _, it := range n.Items {
			if v, ok := scalar(it); ok {
				out = append(out, strings.TrimSpace(v))
			}
		}
	}
	return out
}

// readPerm writes a permissions value the way analysis reads ci_permissions:
// read-all, write-all, {} or "scope: level" lines. Anything else is kept as
// written, which analysis reads as a token that may write.
func readPerm(n *parse.Node, r ref) perm {
	p := perm{ref: r, set: true}
	switch {
	case n == nil || n.Kind == parse.Null:
		p.text, p.set = "unset", false
	case n.Kind == parse.Map && len(n.Entries) == 0:
		p.text = "{}"
	case n.Kind == parse.Map:
		var ls []string
		for _, e := range n.Entries {
			v, ok := scalar(e.Value)
			if !ok {
				v = "?"
			}
			ls = append(ls, oneLine(e.Key)+": "+oneLine(v))
		}
		p.text = strings.Join(ls, "\n")
	default:
		v, ok := scalar(n)
		if !ok {
			v = "?"
		}
		if p.text = oneLine(v); p.text == "" {
			p.text, p.set = "unset", false
		}
	}
	return p
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// writes reads a ci_permissions value the way analysis does.
func writes(p string) bool {
	v := strings.ToLower(strings.TrimSpace(p))
	switch v {
	case "", "unset", "write-all":
		return true
	case "read-all", "{}", "none":
		return false
	}
	for _, l := range strings.Split(v, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		_, lvl, ok := strings.Cut(l, ":")
		if lvl = strings.TrimSpace(lvl); !ok || lvl != "read" && lvl != "none" {
			return true
		}
	}
	return false
}

// riskiest picks the value that writes when a repeated key gave several.
func riskiest(ps []perm) (perm, bool) {
	if len(ps) == 0 {
		return perm{}, false
	}
	for _, p := range ps {
		if writes(p.text) {
			return p, true
		}
	}
	return ps[len(ps)-1], true
}

// own is the permissions a job sets for itself: its own key, else the
// workflow's.
func (j *job) own() (perm, bool) {
	if p, ok := riskiest(j.perms); ok {
		return p, true
	}
	return riskiest(j.wf.perms)
}

// inherit applies a called workflow's permissions to what its caller passed:
// a called workflow may lower the caller's token but not raise it.
func inherit(caller perm, callee *job) perm {
	p, ok := callee.own()
	if !ok || !writes(caller.text) {
		return caller
	}
	return p
}

func (w *workflow) readJob(e parse.Entry, ptr, label string) *job {
	j := &job{wf: w, id: e.Key, label: label, ref: ref{e.Line, ptr}, node: e.Value}
	for _, pe := range entries(e.Value, "permissions") {
		j.perms = append(j.perms, readPerm(pe.Value, ref{pe.Line, ptrJoin(ptr, pe.Key)}))
	}
	for _, ie := range entries(e.Value, "if") {
		if v, ok := scalar(ie.Value); ok {
			j.ifs = append(j.ifs, cond{v, ref{ie.Line, ptrJoin(ptr, ie.Key)}})
		}
	}
	for _, ue := range entries(e.Value, "uses") {
		v, ok := scalar(ue.Value)
		if !ok {
			continue
		}
		v = oneLine(v)
		j.uses, j.usesRef = v, ref{ue.Line, ptrJoin(ptr, ue.Key)}
		if local, ok := strings.CutPrefix(v, "./"); ok {
			local, _, _ = strings.Cut(local, "@")
			if p, ok := clean(local); ok {
				j.calls = p
			}
		}
	}
	return j
}

// wfSet is every workflow of the repository, for following calls and chains.
type wfSet struct {
	all     []*workflow
	byPath  map[string]*workflow
	callers map[*workflow][]*job
}

func (s *scanner) workflows(fs []*File) {
	set := &wfSet{byPath: map[string]*workflow{}, callers: map[*workflow][]*job{}}
	for _, f := range fs {
		if w := s.readWorkflow(f); w != nil {
			set.all = append(set.all, w)
			set.byPath[f.Path] = w
		}
	}
	for _, w := range set.all {
		for _, j := range w.jobs {
			if callee := set.byPath[j.calls]; callee != nil {
				set.callers[callee] = append(set.callers[callee], j)
			}
		}
	}
	for _, w := range set.all {
		for _, j := range w.jobs {
			if j.calls != "" {
				continue
			}
			ss := s.jobSteps(j)
			if len(ss.hits) == 0 {
				continue
			}
			for _, chain := range set.chains(w, 0, nil) {
				s.emitCI(set, chain, j, ss)
			}
		}
	}
}

const maxChains = 64

// chains lists the ways a job of w can start: on w's own triggers, and
// through each local caller of w. The outermost caller comes first.
func (set *wfSet) chains(w *workflow, depth int, stack []*workflow) [][]*job {
	if depth >= maxCallDepth || slices.Contains(stack, w) {
		return [][]*job{nil}
	}
	var out [][]*job
	callers := set.callers[w]
	if onlyCall := len(w.events) == 1 && w.events[0].name == "workflow_call"; !onlyCall || len(callers) == 0 {
		out = append(out, nil)
	}
	stack = append(stack, w)
	for _, cj := range callers {
		for _, c := range set.chains(cj.wf, depth+1, stack) {
			if len(out) >= maxChains {
				return out
			}
			out = append(out, append(slices.Clip(c), cj))
		}
	}
	return out
}

// triggers lists w's events; a workflow_run trigger adds the events of the
// workflows it follows as "workflow_run:<event>".
func (set *wfSet) triggers(w *workflow) []event {
	out := slices.Clone(w.events)
	if !slices.ContainsFunc(w.events, func(e event) bool { return e.name == "workflow_run" }) {
		return out
	}
	seen := map[*workflow]bool{w: true}
	var follow func(*workflow, int)
	follow = func(x *workflow, depth int) {
		if depth > maxCallDepth {
			return
		}
		for _, name := range x.upstream {
			for _, u := range set.all {
				if seen[u] || !strings.EqualFold(u.name, name) && !(u.name == "" && u.f.Path == name) {
					continue
				}
				seen[u] = true
				for _, e := range u.events {
					if e.name == "workflow_run" {
						continue
					}
					n := "workflow_run:" + e.name
					if !slices.ContainsFunc(out, func(o event) bool { return o.name == n }) {
						out = append(out, event{name: n, ref: e.ref, from: u})
					}
				}
				follow(u, depth+1)
			}
		}
	}
	follow(w, 0)
	return out
}
