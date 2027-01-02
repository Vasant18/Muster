// Package analysis turns census records into contexts, capabilities, the
// trifecta verdict, findings, owners and scores. It is a pure function of its
// input: the same records in any order give the same result.
package analysis

import (
	"cmp"
	"encoding/json"
	"slices"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// Input is everything one analysis run reads.
type Input struct {
	Records  []model.Record
	Notes    []model.Note    // parse, limit and instruction-file notes from the collectors and parsers
	Previous []model.Record  // the previous snapshot's records; empty on the first snapshot
	Open     []model.Finding // the previous snapshot's findings
	Catalog  *catalog.Catalog
	Weights  Weights
	Accepted []Accepted
	Owners   []OwnerEntry // owners.csv
	Authors  []Commit     // the --authors file
	// AgentAuthors replaces Authors for the agents it names: file paths repeat
	// between repositories.
	AgentAuthors map[model.ID][]Commit
	// RegistryLoaded is true when the census was compared with a registry;
	// Stale lists the registry entries no agent matched for too long.
	RegistryLoaded bool
	Stale          []StaleEntry
	// SkillSourcesAllowed adds the tenant's skill sources to the catalogue's.
	SkillSourcesAllowed []string
	Now                 time.Time // the snapshot time; accepted risks expire against it
	// HostSources lists each host's source files, when the records span hosts.
	HostSources map[model.ID]map[model.ID]bool
	// Instructions and PreviousInstructions list what each host's instruction
	// paths hold now and held in the previous snapshot. Without them the
	// records are read as one host's.
	Instructions, PreviousInstructions map[model.ID][]InstructionFile
}

// Accepted is one accepted risk. It matches a finding by ID, or by rule and
// subject.
type Accepted struct {
	Finding model.ID
	Rule    string
	Subject model.ID
	Reason  model.Text
	By      model.Text
	Expires string // YYYY-MM-DD; empty never expires
	// Severity is the highest the acceptance covers; nil sets no bound.
	Severity *model.Severity
}

// OwnerEntry is one owners.csv row: an OS account or e-mail and its owner.
type OwnerEntry struct {
	Account   string
	Principal model.Text
	Name      model.Text
	Team      model.Text
	Shared    bool
}

// Commit is one commit of the --authors file: its author and changed files.
type Commit struct {
	Email string
	Files []string
	Count int // commits this stands for; 0 means one
}

// StaleEntry is a registry entry no census agent matched for longer than the
// configured number of days.
type StaleEntry struct {
	Subject  model.ID
	Name     model.Text
	Evidence model.Evidence
	Days     int
}

// Result is the analysis output.
type Result struct {
	Agents       []model.Agent
	Contexts     []model.Context
	Capabilities []model.Capability
	Owners       []model.Owner
	Findings     []model.Finding
	Scores       []Score
	Unparsed     []model.ID // permission rules that match nothing because they could not be read
}

// Run analyses one snapshot.
func Run(in Input) Result {
	if in.Catalog == nil {
		in.Catalog = &catalog.Catalog{}
	}
	if in.Weights.Points == nil {
		in.Weights = DefaultWeights()
	}
	w := newWorld(&in, in.Records)
	w.analyseContexts()
	w.rules()
	switch {
	case len(in.Previous) > 0:
		w.drift(newWorld(&in, in.Previous))
	case len(in.PreviousInstructions) > 0:
		// Every host was stale: the listings remain, and nothing else is compared.
		w.driftInstructions(newWorld(&in, nil))
	}
	w.attributeOwners()
	w.applyAccepted()
	return w.result()
}

// world indexes one snapshot's records.
type world struct {
	in     *Input
	cat    *catalog.Catalog
	tenant string

	agents   []*model.Agent
	agentBy  map[model.ID]*model.Agent
	contexts []*model.Context
	ctxBy    map[model.ID]*model.Context
	ctxOf    map[model.ID][]*model.Context
	servers  []*model.McpServer
	srvBy    map[model.ID][]*model.McpServer
	skills   []*model.Skill
	hooks    []*model.Hook
	creds    []*model.Credential
	perms    []*model.Permission
	inCaps   []*model.Capability
	sources  []*model.Source
	owners   []*model.Owner

	projects     map[string]bool      // the projects that have a context
	users        map[string]bool      // the agents' users
	homeProjects map[string]bool      // their projects, as "~/" paths
	homeEntries  []catalog.AllowEntry // what is read from a user's home
	userFiles    map[string]bool      // paths a user context cites
	projectFiles map[string]bool      // paths, and whether they lie in a project
	entryKeys    map[[2]string]string // user and pointer segment to the project it names

	ctxa     map[model.ID]*ctxAnalysis
	caps     []model.Capability
	findings []model.Finding
	unparsed []model.ID
	newOwner []model.Owner
}

// sortRecords orders records by ID, then by content, so that input order
// never changes the result.
func sortRecords(rs []model.Record) []model.Record {
	type keyed struct {
		r model.Record
		k string
	}
	ks := make([]keyed, 0, len(rs))
	for _, r := range rs {
		if r == nil {
			continue
		}
		b, _ := json.Marshal(r)
		ks = append(ks, keyed{r, string(b)})
	}
	slices.SortFunc(ks, func(a, b keyed) int {
		return cmp.Or(cmp.Compare(a.r.RecordID(), b.r.RecordID()), cmp.Compare(a.k, b.k))
	})
	out := make([]model.Record, len(ks))
	for i, k := range ks {
		out[i] = k.r
	}
	return out
}

func newWorld(in *Input, rs []model.Record) *world {
	w := &world{in: in, cat: in.Catalog, agentBy: map[model.ID]*model.Agent{}, ctxBy: map[model.ID]*model.Context{},
		ctxOf: map[model.ID][]*model.Context{}, srvBy: map[model.ID][]*model.McpServer{}, ctxa: map[model.ID]*ctxAnalysis{},
		projects: map[string]bool{}, userFiles: map[string]bool{}, users: map[string]bool{}, homeProjects: map[string]bool{}, projectFiles: map[string]bool{}, entryKeys: map[[2]string]string{}}
	for _, r := range sortRecords(rs) {
		if w.tenant == "" {
			w.tenant = r.Rec().Tenant
		}
		switch x := r.(type) {
		case *model.Agent:
			a := *x
			if old, ok := w.agentBy[a.ID]; ok {
				mergeAgent(old, &a)
				continue
			}
			a.Modes = cloneModes(a.Modes)
			w.agentBy[a.ID] = &a
			w.agents = append(w.agents, &a)
		case *model.Context:
			c := *x
			if old, ok := w.ctxBy[c.ID]; ok {
				mergeContext(old, &c)
				continue
			}
			c.Servers = slices.Clone(c.Servers)
			c.ActiveServers = slices.Clone(c.ActiveServers)
			w.ctxBy[c.ID] = &c
			w.contexts = append(w.contexts, &c)
		case *model.McpServer:
			s := *x
			w.servers = append(w.servers, &s)
			w.srvBy[s.ID] = append(w.srvBy[s.ID], &s)
		case *model.Skill:
			s := *x
			w.skills = append(w.skills, &s)
		case *model.Hook:
			h := *x
			w.hooks = append(w.hooks, &h)
		case *model.Credential:
			c := *x
			w.creds = append(w.creds, &c)
		case *model.Permission:
			p := *x
			w.perms = append(w.perms, &p)
		case *model.Capability:
			c := *x
			w.inCaps = append(w.inCaps, &c)
		case *model.Source:
			s := *x
			w.sources = append(w.sources, &s)
		case *model.Owner:
			o := *x
			w.owners = append(w.owners, &o)
		}
	}
	w.linkContexts()
	w.findProjects()
	return w
}

func cloneModes(m map[string]model.Text) map[string]model.Text {
	out := make(map[string]model.Text, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// mergeAgent folds a second record with the same ID into the first. Every
// candidate value counts; for a mode set twice the looser value is kept.
func mergeAgent(a, b *model.Agent) {
	a.Ambiguous = true
	a.Evidence = append(a.Evidence, b.Evidence...)
	a.Contexts = append(a.Contexts, b.Contexts...)
	a.Modes = LooserModes(a.Modes, b.Modes)
	a.SeenRunning = a.SeenRunning || b.SeenRunning
	if a.ToolVersion.IsZero() {
		a.ToolVersion = b.ToolVersion
	}
}

func mergeContext(a, b *model.Context) {
	a.Ambiguous = true
	a.Evidence = append(a.Evidence, b.Evidence...)
	a.Servers = append(a.Servers, b.Servers...)
	a.ActiveServers = append(a.ActiveServers, b.ActiveServers...)
	if SandboxRank(b.Sandbox) > SandboxRank(a.Sandbox) {
		a.Sandbox = b.Sandbox
	}
}

// SandboxRank orders sandboxes from strictest to loosest.
func SandboxRank(s model.Sandbox) int {
	switch s {
	case model.SandboxReadOnly:
		return 0
	case model.SandboxWorkspaceWriteNoNetwork:
		return 1
	case model.SandboxWorkspaceWrite:
		return 2
	case model.SandboxNone:
		return 4
	}
	return 3 // unknown or empty
}

// linkContexts joins agents and contexts both ways and gives an agent with no
// context one inferred context, so nothing escapes analysis by leaving the
// context out.
func (w *world) linkContexts() {
	seen := map[[2]model.ID]bool{}
	add := func(a model.ID, c *model.Context) {
		if seen[[2]model.ID{a, c.ID}] {
			return
		}
		seen[[2]model.ID{a, c.ID}] = true
		w.ctxOf[a] = append(w.ctxOf[a], c)
	}
	for _, c := range w.contexts {
		add(c.Agent, c)
	}
	for _, a := range w.agents {
		for _, id := range a.Contexts {
			if c, ok := w.ctxBy[id]; ok {
				add(a.ID, c)
			}
		}
		if len(w.ctxOf[a.ID]) == 0 {
			c := &model.Context{Common: model.Common{ID: model.ContextID(a.Tenant, a.ID, ""), Kind: model.KindContext,
				Tenant: a.Tenant, Confidence: model.Inferred, Evidence: slices.Clone(a.Evidence)}, Agent: a.ID}
			w.contexts = append(w.contexts, c)
			w.ctxBy[c.ID] = c
			add(a.ID, c)
		}
	}
	slices.SortFunc(w.contexts, func(a, b *model.Context) int { return cmp.Compare(a.ID, b.ID) })
	for k := range w.ctxOf {
		slices.SortFunc(w.ctxOf[k], func(a, b *model.Context) int { return cmp.Compare(a.ID, b.ID) })
	}
}

// agentOf returns the agent a context belongs to, or nil.
func (w *world) agentOf(c *model.Context) *model.Agent { return w.agentBy[c.Agent] }

// agentsOf lists the agents a subject belongs to, for scoring.
func (w *world) agentsOf(id model.ID) []model.ID {
	var out []model.ID
	add := func(a model.ID) {
		if a != "" && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	switch id.Kind() {
	case model.KindAgent:
		add(id)
	case model.KindContext:
		if c, ok := w.ctxBy[id]; ok {
			add(c.Agent)
		}
	case model.KindMcpServer:
		for _, c := range w.contexts {
			if ca := w.ctxa[c.ID]; ca != nil && ca.hasServer(id) {
				add(c.Agent)
			}
		}
	case model.KindCredential:
		for _, cr := range w.creds {
			if cr.ID == id && cr.Agent != "" && cr.Agent != id {
				for _, a := range w.agentsOf(cr.Agent) {
					add(a)
				}
			}
		}
	case model.KindHook:
		for _, h := range w.hooks {
			if h.ID == id {
				for _, a := range w.agentsOf(h.Context) {
					add(a)
				}
			}
		}
	case model.KindSkill:
		for _, s := range w.skills {
			if s.ID == id {
				add(s.Agent)
			}
		}
	case model.KindPermission:
		for _, p := range w.perms {
			if p.ID == id {
				for _, a := range w.agentsOf(p.Context) {
					add(a)
				}
			}
		}
	case model.KindCapability:
		for _, c := range w.caps {
			if c.ID == id {
				for _, a := range w.agentsOf(c.Context) {
					add(a)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// evidenceOf returns the evidence of any record with the given ID.
func (w *world) evidenceOf(id model.ID) []model.Evidence {
	var out []model.Evidence
	if a, ok := w.agentBy[id]; ok {
		out = append(out, a.Evidence...)
	}
	if c, ok := w.ctxBy[id]; ok {
		out = append(out, c.Evidence...)
	}
	for _, s := range w.srvBy[id] {
		out = append(out, s.Evidence...)
	}
	for _, s := range w.skills {
		if s.ID == id {
			out = append(out, s.Evidence...)
		}
	}
	for _, h := range w.hooks {
		if h.ID == id {
			out = append(out, h.Evidence...)
		}
	}
	for _, c := range w.creds {
		if c.ID == id {
			out = append(out, c.Evidence...)
		}
	}
	for _, p := range w.perms {
		if p.ID == id {
			out = append(out, p.Evidence...)
		}
	}
	for _, c := range w.caps {
		if c.ID == id {
			out = append(out, c.Evidence...)
		}
	}
	for _, s := range w.sources {
		if s.ID == id {
			out = append(out, s.Evidence...)
		}
	}
	return out
}

func (w *world) result() Result {
	r := Result{Unparsed: w.unparsed}
	slices.Sort(r.Unparsed)
	r.Unparsed = slices.Compact(r.Unparsed)
	sortFindings(w.findings)
	r.Findings = w.findings
	r.Scores = w.score()
	scoreBy := map[model.ID]int{}
	for _, s := range r.Scores {
		scoreBy[s.Agent] = s.Value
	}
	for _, a := range w.agents {
		x := *a
		v := scoreBy[a.ID]
		x.Score = &v
		x.Verdict = model.VerdictNone
		for _, c := range w.ctxOf[a.ID] {
			if verdictRank(c.Verdict) > verdictRank(x.Verdict) {
				x.Verdict = c.Verdict
			}
		}
		r.Agents = append(r.Agents, x)
	}
	for _, c := range w.contexts {
		r.Contexts = append(r.Contexts, *c)
	}
	r.Capabilities = w.caps
	slices.SortFunc(r.Capabilities, func(a, b model.Capability) int { return cmp.Compare(a.ID, b.ID) })
	r.Owners = w.newOwner
	slices.SortFunc(r.Owners, func(a, b model.Owner) int { return cmp.Compare(a.ID, b.ID) })
	r.Owners = slices.CompactFunc(r.Owners, func(a, b model.Owner) bool { return a.ID == b.ID })
	return r
}

func verdictRank(v model.Verdict) int {
	switch v {
	case model.VerdictTrifecta:
		return 3
	case model.VerdictTrifectaPossible:
		return 2
	case model.VerdictTwoLegs:
		return 1
	}
	return 0
}

func sortFindings(fs []model.Finding) {
	slices.SortFunc(fs, func(a, b model.Finding) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), cmp.Compare(a.Rule, b.Rule),
			cmp.Compare(a.Subject, b.Subject), cmp.Compare(a.ID, b.ID))
	})
}
