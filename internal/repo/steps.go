package repo

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// at is a place in a file: the source and path come with the pointer.
type at struct {
	src  model.ID
	path string
	ref
}

// hit is one agent found in a job's steps.
type hit struct {
	tool    string
	version string
	action  bool // a catalogued agent action, not a CLI in run:
	inputs  map[string][]string
	inputAt []at
	ifs     []condAt // the step's if:, and the if: of every composite step around it
	where   at
}

type condAt struct {
	text string
	at
}

type useAt struct {
	uses string
	at
}

// steps is what a job's steps hold, composite actions followed.
type steps struct {
	uses []useAt
	hits []hit
}

// composite is a parsed local composite action.
type composite struct {
	src      model.ID
	path     string
	steps    *parse.Node
	defaults map[string]string
}

func (s *scanner) jobSteps(j *job) steps {
	var out steps
	for _, se := range entries(j.node, "steps") {
		s.scanSteps(se.Value, at{j.wf.src, j.wf.f.Path, ref{se.Line, ptrJoin(j.ptr, se.Key)}}, nil, nil, &out)
	}
	return out
}

// scanSteps reads a list of steps. inputs holds a composite action's input
// values when the steps are a composite action's; stack holds the composite
// actions being read, to stop a cycle.
func (s *scanner) scanSteps(list *parse.Node, base at, inputs map[string]string, stack []string, out *steps) {
	if list == nil || list.Kind != parse.List {
		return
	}
	for i, st := range list.Items {
		if st == nil || st.Kind != parse.Map {
			continue
		}
		sp := base
		sp.ptr, sp.line = base.ptr+"/"+strconv.Itoa(i), st.Line
		var ifs []condAt
		for _, ie := range entries(st, "if") {
			if v, ok := scalar(ie.Value); ok {
				ifs = append(ifs, condAt{v, at{sp.src, sp.path, ref{ie.Line, ptrJoin(sp.ptr, ie.Key)}}})
			}
		}
		for _, ue := range entries(st, "uses") {
			v, ok := scalar(ue.Value)
			if !ok {
				continue
			}
			v = oneLine(v)
			ua := at{sp.src, sp.path, ref{ue.Line, ptrJoin(sp.ptr, ue.Key)}}
			out.uses = append(out.uses, useAt{v, ua})
			if act, ok := s.cat.AgentAction(v); ok {
				name, ver, _ := strings.Cut(v, "@")
				parts := strings.SplitN(strings.ToLower(name), "/", 3)
				h := hit{tool: parts[0] + "/" + parts[1], version: ver, action: true, ifs: ifs, where: ua, inputs: map[string][]string{}}
				for _, we := range entries(st, "with") {
					if we.Value == nil || we.Value.Kind != parse.Map {
						continue
					}
					for _, gi := range act.GuardInputs {
						for _, ie := range entries(we.Value, gi) {
							ia := at{sp.src, sp.path, ref{ie.Line, ptrJoin(ptrJoin(sp.ptr, we.Key), ie.Key)}}
							h.inputAt = append(h.inputAt, ia)
							raw, _ := scalar(ie.Value)
							// a value only known when the job runs is not a user list: leave it out
							if val, ok := resolve(raw, inputs); ok {
								h.inputs[gi] = append(h.inputs[gi], val)
							}
						}
					}
				}
				out.hits = append(out.hits, h)
				continue
			}
			if dir, ok := strings.CutPrefix(v, "./"); ok && len(stack) < maxActionNest {
				dir, _, _ = strings.Cut(dir, "@")
				c := s.composite(dir)
				if c == nil || slices.Contains(stack, c.path) {
					continue
				}
				in := map[string]string{}
				for k, d := range c.defaults {
					in[k] = d
				}
				for _, we := range entries(st, "with") {
					if we.Value == nil || we.Value.Kind != parse.Map {
						continue
					}
					for _, e := range we.Value.Entries {
						raw, _ := scalar(e.Value)
						if val, ok := resolve(raw, inputs); ok {
							in[strings.ToLower(strings.TrimSpace(e.Key))] = val
						} else {
							delete(in, strings.ToLower(strings.TrimSpace(e.Key)))
						}
					}
				}
				var inner steps
				s.scanSteps(c.steps, at{c.src, c.path, ref{c.steps.Line, "/runs/steps"}}, in, append(slices.Clip(stack), c.path), &inner)
				out.uses = append(out.uses, inner.uses...)
				for _, h := range inner.hits {
					h.ifs = append(slices.Clip(ifs), h.ifs...)
					out.hits = append(out.hits, h)
				}
			}
		}
		for _, re := range entries(st, "run") {
			v, ok := scalar(re.Value)
			if !ok {
				continue
			}
			ra := at{sp.src, sp.path, ref{re.Line, ptrJoin(sp.ptr, re.Key)}}
			for _, m := range s.agentCommands(v) {
				out.hits = append(out.hits, hit{tool: m.tool, version: m.version, ifs: ifs, where: ra})
			}
		}
	}
}

// resolve gives a with: value as text. A value that is exactly
// "${{ inputs.NAME }}" takes the composite action's input; any other
// expression is only known when the job runs.
func resolve(raw string, inputs map[string]string) (string, bool) {
	v := strings.TrimSpace(raw)
	if !strings.Contains(v, "${{") {
		return v, true
	}
	inner, ok := strings.CutPrefix(v, "${{")
	if inner, ok2 := strings.CutSuffix(inner, "}}"); ok && ok2 && inputs != nil {
		inner = strings.TrimSpace(inner)
		if name, ok := strings.CutPrefix(inner, "inputs."); ok && isIdent(name) {
			val, found := inputs[strings.ToLower(name)]
			return val, found
		}
	}
	return "", false
}

func isIdent(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r == '_' || r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// composite reads the local action in dir, once.
func (s *scanner) composite(dir string) *composite {
	dir, ok := clean(dir)
	if !ok {
		return nil
	}
	if c, seen := s.actions[dir]; seen {
		return c
	}
	s.actions[dir] = nil
	var f *File
	for _, name := range []string{"action.yml", "action.yaml"} {
		if f = s.files[dir+"/"+name]; f != nil {
			break
		}
	}
	if f == nil {
		return nil
	}
	t, src := s.parsed(f, parse.YAML, parse.WorkflowLimits(s.in.Clock))
	if t == nil {
		return nil
	}
	var c *composite
	for _, re := range entries(t.Root, "runs") {
		using := ""
		for _, ue := range entries(re.Value, "using") {
			using, _ = scalar(ue.Value)
		}
		for _, se := range entries(re.Value, "steps") {
			if !strings.EqualFold(strings.TrimSpace(using), "composite") || se.Value == nil {
				continue
			}
			c = &composite{src: src, path: f.Path, steps: se.Value, defaults: map[string]string{}}
		}
	}
	if c == nil {
		return nil
	}
	for _, ie := range entries(t.Root, "inputs") {
		if ie.Value == nil || ie.Value.Kind != parse.Map {
			continue
		}
		for _, e := range ie.Value.Entries {
			for _, de := range entries(e.Value, "default") {
				if v, ok := scalar(de.Value); ok && !strings.Contains(v, "${{") {
					c.defaults[strings.ToLower(strings.TrimSpace(e.Key))] = strings.TrimSpace(v)
				}
			}
		}
	}
	s.actions[dir] = c
	return c
}

// emitCI writes the ci-agent record of job j started through chain, the
// callers outermost first.
func (s *scanner) emitCI(set *wfSet, chain []*job, j *job, ss steps) {
	outer := j.wf
	if len(chain) > 0 {
		outer = chain[0].wf
	}
	var evs []model.Evidence
	add := func(a at) { evs = addEvidence(evs, s.ev(a.src, a.path, a.line, a.ptr)) }
	atOf := func(w *workflow, r ref) at { return at{w.src, w.f.Path, r} }

	path := append(slices.Clip(chain), j)
	labels := make([]string, len(path))
	ambiguous := false
	for i, c := range path {
		labels[i] = c.label
		ambiguous = ambiguous || c.wf.ambiguous
		add(atOf(c.wf, c.ref))
	}
	label := strings.Join(labels, " > ")

	var trig []string
	for _, e := range set.triggers(outer) {
		trig = append(trig, e.name)
		w := outer
		if e.from != nil {
			w = e.from
		}
		add(atOf(w, e.ref))
	}

	p, ok := path[0].own()
	if !ok {
		p = perm{text: "unset"}
	}
	for _, c := range path[1:] {
		p = inherit(p, c)
	}
	if p.set {
		for _, c := range path {
			if q, ok := c.own(); ok && q.ref == p.ref && q.text == p.text {
				add(atOf(c.wf, p.ref))
				break
			}
		}
	}

	var secrets []string
	for _, c := range path {
		for _, r := range secretsOf(c) {
			if !slices.ContainsFunc(secrets, func(x string) bool { return strings.EqualFold(x, r.name) }) {
				secrets = append(secrets, r.name)
				add(atOf(c.wf, r.ref))
			}
		}
	}

	var uses []string
	for _, c := range chain {
		uses = append(uses, c.uses)
		add(atOf(c.wf, c.usesRef))
	}
	for _, u := range ss.uses {
		uses = append(uses, u.uses)
	}

	var guards []string
	addGuard := func(text string, a at) {
		if checksAuthor(text) && !slices.Contains(guards, oneLine(text)) {
			guards = append(guards, oneLine(text))
			add(a)
		}
	}
	for _, c := range path {
		for _, ic := range c.ifs {
			addGuard(ic.text, atOf(c.wf, ic.ref))
		}
	}

	modes := map[string]model.Text{}
	inputs := map[string][]string{}
	tool, version, declared := "", "", false
	for _, h := range ss.hits {
		add(h.where)
		if tool == "" || h.action && !declared {
			tool, version = h.tool, h.version
		}
		declared = declared || h.action
		for _, ic := range h.ifs {
			addGuard(ic.text, ic.at)
		}
		for _, ia := range h.inputAt {
			add(ia)
		}
		for k, vs := range h.inputs {
			inputs[k] = append(inputs[k], vs...)
		}
	}
	modes[model.ModeCITriggers] = model.T(strings.Join(trig, "\n"))
	modes[model.ModeCIPermissions] = model.T(p.text)
	if len(secrets) > 0 {
		modes[model.ModeCISecrets] = model.T(strings.Join(secrets, "\n"))
	}
	if len(uses) > 0 {
		modes[model.ModeCIUses] = model.T(strings.Join(uses, "\n"))
	}
	if len(guards) > 0 {
		modes[model.ModeCIGuard] = model.T(strings.Join(guards, "\n"))
	}
	keys := make([]string, 0, len(inputs))
	for k := range inputs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		modes[model.ModeCIInputPrefix+k] = model.T(strings.Join(inputs[k], ","))
	}

	conf := model.Inferred
	if declared {
		conf = model.Declared
	}
	s.recs = append(s.recs, &model.Agent{
		Common: model.Common{ID: model.AgentID(s.in.Tenant, s.in.Host, tool, "", s.in.Repo+":"+label), Kind: model.KindAgent,
			Tenant: s.in.Tenant, Confidence: conf, Evidence: evs, Ambiguous: ambiguous},
		Name: model.T(label), AgentKind: model.CIAgent, Tool: tool, ToolVersion: model.T(version), Host: s.in.Host,
		Modes: modes, Registry: model.RegistryNotCompared,
	})
}
