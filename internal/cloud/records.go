package cloud

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
)

// Result is what an import gives the census: records, notes about rows that
// could not be read, and plain statements for the operator.
type Result struct {
	Records []model.Record
	Notes   []model.Note
	Info    []string
}

// Collector names the importer in a source record.
const Collector = "import-cloud"

// Marker permissions say that part of what an agent can do is not known. No
// catalogue entry carries these names, so each one becomes unknown-tools.
const (
	markerUnlisted   = "unlisted"   // the resource lists no tools
	markerUnresolved = "unresolved" // an identity whose grants are not known
	markerUnreadable = "unreadable" // a row had a field that could not be read
	markerNegated    = "negated"    // a statement that grants everything except something
	markerNoAddress  = "no-address" // an MCP tool without a server address
)

// RulePrefix starts the rule text of every cloud permission.
const RulePrefix = "cloud:"

// ScopeKey is the ID part of a permission's scope: the resource is part of
// the identity of a permission so that one action on two resources stays two.
func ScopeKey(pattern string) string { return string(model.ScopeManaged) + ":" + pattern }

// Tool is the agent's tool name; a record may name a catalogue tool instead.
func toolOf(typ string) string {
	switch typ {
	case TypeBedrockAgent, TypeAgentCoreRuntime, TypeAgentCoreGateway, TypeAzureFoundry, TypeVertexEngine:
		return typ
	}
	return ""
}

// AgentKey is the stable part of an agent's ID.
func AgentKey(account, resource string) string { return account + ":" + resource }

// Links gives grants of identities held by other imports of the same tenant,
// so that a workload that assumes a cloud role gets that role's grants.
type Links struct {
	tenant string
	by     map[string][]linkedGrant
}

type linkedGrant struct {
	provider Provider
	account  string
	grant    Grant
}

// NewLinks indexes the grants of the imports that belong to the tenant. An
// import of another tenant is never read.
func NewLinks(tenant string, imps ...*Import) *Links {
	l := &Links{tenant: tenant, by: map[string][]linkedGrant{}}
	for _, imp := range imps {
		if imp == nil || imp.Tenant != tenant || (imp.Provider != AWS && imp.Provider != GCP) {
			continue
		}
		for _, g := range imp.Rows.Grants {
			k := strings.ToLower(g.Identity)
			l.by[k] = append(l.by[k], linkedGrant{imp.Provider, imp.Account, g})
		}
	}
	for _, rows := range l.by {
		slices.SortFunc(rows, func(a, b linkedGrant) int {
			return cmp.Or(cmp.Compare(a.provider, b.provider), cmp.Compare(a.account, b.account), cmp.Compare(a.grant.Action, b.grant.Action),
				cmp.Compare(a.grant.Resource, b.grant.Resource), cmp.Compare(a.grant.Policy, b.grant.Policy))
		})
	}
	return l
}

func (l *Links) of(tenant, identity string) []linkedGrant {
	if l == nil || l.tenant != tenant {
		return nil
	}
	return l.by[strings.ToLower(identity)]
}

// Locations lists the places an import covers: the ones the files said, and
// the places of its agents.
func Locations(imp *Import) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range imp.Locations {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	for _, a := range imp.Rows.Agents {
		if !seen[a.Location] {
			seen[a.Location] = true
			out = append(out, a.Location)
		}
	}
	slices.Sort(out)
	return out
}

// Records turns an import into records. The result does not depend on the
// order of files or of rows.
func Records(imp *Import, cat *catalog.Catalog, links *Links) Result {
	m := &mapper{imp: imp, cat: cat, links: links, tenant: imp.Tenant, scope: string(imp.Provider) + ":" + imp.Account,
		servers: map[model.ID]*model.McpServer{}}
	m.index()
	m.sources()
	m.agents()
	for _, id := range sortedKeys(m.servers) {
		m.recs = append(m.recs, m.servers[id])
	}
	return Result{Records: m.recs, Notes: m.notes, Info: m.info}
}

type mapper struct {
	imp    *Import
	cat    *catalog.Catalog
	links  *Links
	tenant string
	scope  string

	srcIDs  []model.ID
	srcPath []string

	tools     map[string][]Tool
	secrets   map[string][]Secret
	endpoints map[string][]Endpoint
	grants    map[string][]Grant
	creators  map[string][]Creator
	servers   map[model.ID]*model.McpServer
	recs      []model.Record
	notes     []model.Note
	info      []string
}

func sortedKeys[V any](m map[model.ID]V) []model.ID {
	out := make([]model.ID, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (m *mapper) index() {
	r := &m.imp.Rows
	m.tools, m.secrets, m.endpoints = map[string][]Tool{}, map[string][]Secret{}, map[string][]Endpoint{}
	m.grants, m.creators = map[string][]Grant{}, map[string][]Creator{}
	for _, t := range r.Tools {
		m.tools[t.Agent] = append(m.tools[t.Agent], t)
	}
	for _, s := range r.Secrets {
		m.secrets[s.Agent] = append(m.secrets[s.Agent], s)
	}
	for _, e := range r.Endpoints {
		m.endpoints[e.Agent] = append(m.endpoints[e.Agent], e)
	}
	for _, g := range r.Grants {
		k := strings.ToLower(g.Identity)
		m.grants[k] = append(m.grants[k], g)
	}
	for _, c := range r.Creators {
		k := strings.ToLower(c.Resource)
		m.creators[k] = append(m.creators[k], c)
	}
}

func rowsOf[T any](rows []T, file int, w func(*T) *Where) []string {
	var out []string
	for i := range rows {
		c := rows[i]
		wh := w(&c)
		if wh.File != file {
			continue
		}
		wh.File = 0
		b, _ := json.Marshal(c)
		out = append(out, string(b))
	}
	return out
}

// fileRows names a file by the normalised rows read from it, so the same rows
// give the same source whatever the file looked like.
func (m *mapper) fileRows(file int) (digest string, unreadable bool) {
	r := m.imp.Rows
	var parts []string
	parts = append(parts, rowsOf(r.Agents, file, func(x *Agent) *Where { return &x.Where })...)
	parts = append(parts, rowsOf(r.Tools, file, func(x *Tool) *Where { return &x.Where })...)
	parts = append(parts, rowsOf(r.Grants, file, func(x *Grant) *Where { return &x.Where })...)
	parts = append(parts, rowsOf(r.Secrets, file, func(x *Secret) *Where { return &x.Where })...)
	parts = append(parts, rowsOf(r.Endpoints, file, func(x *Endpoint) *Where { return &x.Where })...)
	parts = append(parts, rowsOf(r.Creators, file, func(x *Creator) *Where { return &x.Where })...)
	slices.Sort(parts)
	sum := sha256.Sum256([]byte(string(m.imp.Files[file].Kind) + "\x00" + strings.Join(parts, "\n")))
	for _, p := range parts {
		if strings.Contains(p, `"unreadable"`) {
			unreadable = true
		}
	}
	return hex.EncodeToString(sum[:]), unreadable
}

func (m *mapper) sources() {
	count := map[Kind]int{}
	for _, in := range m.imp.Files {
		count[in.Kind]++
	}
	seen := map[Kind]int{}
	for i, in := range m.imp.Files {
		path := m.scope + "/" + string(in.Kind)
		if count[in.Kind] > 1 {
			seen[in.Kind]++
			path += "#" + strconv.Itoa(seen[in.Kind])
		}
		sum, bad := m.fileRows(i)
		id := model.SourceID(m.tenant, sum)
		m.srcIDs = append(m.srcIDs, id)
		m.srcPath = append(m.srcPath, path)
		parse := model.ParseOK
		if bad {
			parse = model.ParseNotes
		}
		s := &model.Source{Path: model.T(path), SHA256: sum, Size: int64(in.Size), Collector: Collector, CollectorVersion: "1",
			Format: "cloud-export", Parse: parse}
		s.Common = model.Common{ID: id, Kind: model.KindSource, Tenant: m.tenant, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: id, Path: model.T(path)}}}
		m.recs = append(m.recs, s)
	}
}

func (m *mapper) evidence(file int) []model.Evidence {
	if file < 0 || file >= len(m.srcIDs) {
		return nil
	}
	return []model.Evidence{{Source: m.srcIDs[file], Path: model.T(m.srcPath[file])}}
}

func (m *mapper) note(w Where, what string) {
	for _, field := range w.Unreadable {
		m.notes = append(m.notes, model.Note{Rule: "MS-901", Reason: "shape", Source: m.srcIDs[w.File], Path: model.T(m.srcPath[w.File]),
			Pointer: model.T(field), Message: model.T("expected a readable " + what + " value")})
	}
}

// verdict says what an agent row is.
type verdict struct {
	tool string
	kind model.AgentKind
	conf model.Confidence
	why  string
}

func (m *mapper) judge(a Agent) (v verdict, ok bool, modelKey bool) {
	switch m.imp.Provider {
	case AWS, Azure, GCP:
		t := toolOf(a.Type)
		if t == "" {
			t = a.Type
		}
		return verdict{t, model.CloudAgent, model.Observed, "listed"}, true, false
	}
	if a.Type == TypeCustomAgent {
		switch a.WorkloadKind {
		case "Agent", "SandboxAgent":
			return verdict{"kagent", model.CloudAgent, model.Observed, "kagent"}, true, false
		case "Sandbox", "SandboxTemplate":
			return verdict{"agent-sandbox", model.CloudAgent, model.Presumed, "sandbox"}, true, false
		}
		return verdict{}, false, false
	}
	for _, img := range a.Images {
		if hit, ok := m.cat.MatchImage(img); ok {
			return verdict{hit.Tool, hit.Kind, model.Observed, "image:" + hit.Image}, true, false
		}
	}
	if len(a.Signals) > 0 {
		sigs := slices.Clone(a.Signals)
		slices.Sort(sigs)
		name := sigs[0]
		if _, after, ok := strings.Cut(name, ":"); ok {
			name = after
		}
		return verdict{name, model.CloudAgent, model.Inferred, "signal:" + strings.Join(sigs, ",")}, true, false
	}
	if a.Repo != "" {
		return verdict{"workload", model.CloudAgent, model.Inferred, "repo"}, true, false
	}
	return verdict{}, false, slices.ContainsFunc(a.EnvNames, isModelKey)
}

var modelKeyPrefixes = []string{"OPENAI_", "ANTHROPIC_", "GEMINI_", "GOOGLE_API_KEY", "MISTRAL_", "COHERE_", "AZURE_OPENAI_", "GROQ_", "HF_TOKEN",
	"HUGGINGFACE_", "TOGETHER_", "DEEPSEEK_", "XAI_", "PERPLEXITY_"}

func isModelKey(name string) bool {
	n := strings.ToUpper(name)
	return slices.ContainsFunc(modelKeyPrefixes, func(p string) bool { return strings.HasPrefix(n, p) }) &&
		(strings.HasSuffix(n, "_KEY") || strings.HasSuffix(n, "_TOKEN") || strings.HasSuffix(n, "API_KEY") || n == "HF_TOKEN")
}

func (m *mapper) agents() {
	rows := slices.Clone(m.imp.Rows.Agents)
	slices.SortStableFunc(rows, func(a, b Agent) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Resource), strings.ToLower(b.Resource)), cmp.Compare(a.Resource, b.Resource))
	})
	seen := map[string]bool{}
	plain, withKey := 0, 0
	for _, a := range rows {
		k := strings.ToLower(a.Resource)
		if seen[k] || a.Resource == "" {
			continue
		}
		seen[k] = true
		v, ok, key := m.judge(a)
		if !ok {
			plain++
			if key {
				withKey++
			}
			continue
		}
		m.agent(a, v)
	}
	if plain > 0 {
		m.info = append(m.info, fmt.Sprintf("%d workloads are not agents: no agent image, framework signal or repository link", plain))
	}
	if withKey > 0 {
		m.info = append(m.info, fmt.Sprintf("%d of them hold a model API key in the environment; a key alone does not make an agent", withKey))
	}
}

type permSpec struct {
	rule     string
	pattern  string
	decision model.Decision
	file     int
	marker   bool
}

// clean makes a value from a file safe to keep as one line of a mode.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "")
	}
	return s
}

func lines(vals []string) string { return strings.Join(vals, "\n") }

func (m *mapper) agent(a Agent, v verdict) {
	aid := model.AgentID(m.tenant, "", v.tool, "", AgentKey(m.imp.Account, a.Resource))
	cid := model.ContextID(m.tenant, aid, "")
	name := a.Name
	if name == "" {
		name = "(unnamed " + a.Resource + ")"
	}
	ev := m.evidence(a.File)
	ag := &model.Agent{Name: model.T(name), AgentKind: v.kind, Tool: v.tool, Contexts: []model.ID{cid}, Modes: map[string]model.Text{}}
	ag.Common = model.Common{ID: aid, Kind: model.KindAgent, Tenant: m.tenant, Confidence: v.conf, Evidence: ev}
	md := ag.Modes
	set := func(k, val string) {
		if val != "" {
			md[k] = model.T(val)
		}
	}
	state := a.State
	if state == "" {
		state = StateUnknown
	}
	set(model.ModeCloudProvider, string(m.imp.Provider))
	set(model.ModeCloudAccount, m.imp.Account)
	set(model.ModeCloudResource, a.Resource)
	set(model.ModeCloudState, state)
	set(model.ModeCloudLocation, a.Location)
	set(model.ModeCloudWhy, v.why)
	set(model.ModeCloudRepo, clean(a.Repo, 200))
	m.note(a.Where, "agent")

	var perms []permSpec
	unmapped := map[string]bool{}
	mark := func(kind, what string, file int) {
		unmapped[what] = true
		perms = append(perms, permSpec{rule: RulePrefix + "role:" + kind, pattern: what, decision: model.DecisionAllow, file: file, marker: true})
	}
	if len(a.Unreadable) > 0 {
		mark(markerUnreadable, "agent row", a.File)
	}
	if m.imp.Provider == GCP {
		mark(markerUnlisted, "tools are not listed", a.File)
	}

	conditional := 0
	var identities, linkedFrom []string
	idents := slices.Clone(a.Identities)
	slices.SortFunc(idents, func(x, y Identity) int { return cmp.Or(cmp.Compare(x.How, y.How), cmp.Compare(x.ID, y.ID)) })
	toolAsks := m.toolAsks(a)
	shared := false
	token := map[string]bool{}
	for _, id := range idents {
		identities = append(identities, id.How+" "+id.ID)
		if strings.HasSuffix(strings.ToLower(id.ID), "@gcp-sa-aiplatform-re.iam.gserviceaccount.com") {
			shared = true
		}
		switch id.Mounted {
		case Yes:
			token["mounted"] = true
		case No:
			token["not-mounted"] = true
		case Unknown:
			token["unknown"] = true
		}
		dec := model.DecisionAllow
		if id.How == HowTool && toolAsks[strings.ToLower(id.ID)] {
			dec = model.DecisionAsk
		}
		own := m.grants[strings.ToLower(id.ID)]
		var found []linkedGrant
		if id.How == HowWorkload {
			found = m.links.of(m.tenant, id.ID)
		}
		resolved := id.Resolved == Yes
		if id.How == HowWorkload {
			resolved = len(found) > 0
		}
		if !resolved && !(m.imp.Provider == GCP) {
			mark(markerUnresolved, id.ID, a.File)
		}
		for _, g := range own {
			if g.Policy == "securityContext.privileged" && !a.Privileged {
				continue
			}
			m.addGrant(&perms, mark, g, id.How, "", dec, &conditional)
		}
		for _, lg := range found {
			m.addGrant(&perms, mark, lg.grant, id.How, string(lg.provider)+":", dec, &conditional)
			linkedFrom = append(linkedFrom, string(lg.provider)+":"+lg.account+" "+id.ID)
		}
	}

	switch {
	case token["mounted"]:
		set(model.ModeCloudToken, "mounted")
	case token["unknown"]:
		set(model.ModeCloudToken, "unknown")
	case token["not-mounted"]:
		set(model.ModeCloudToken, "not-mounted")
	}

	var toolServers []model.ID
	for _, t := range m.sortedTools(a) {
		if t.Enabled == No {
			continue
		}
		m.note(t.Where, "tool")
		if len(t.Unreadable) > 0 {
			mark(markerUnreadable, "tool "+t.Name, t.File)
		}
		dec := model.DecisionAllow
		if t.Approval == ApprovalAsk {
			dec = model.DecisionAsk
		}
		if t.Kind == ToolMCP {
			if t.Endpoint != "" {
				toolServers = append(toolServers, m.server(t, cid))
			} else {
				mark(markerNoAddress, "mcp tool "+t.Name, t.File)
			}
		}
		if m.imp.Provider == Kubernetes {
			if t.Kind == ToolOther {
				perms = append(perms, permSpec{rule: RulePrefix + "tool:" + clean(t.Name, 200), pattern: clean(t.Name, 200), decision: dec, file: t.File})
			}
		} else if t.Type != "" && t.Type != "mcp" {
			perms = append(perms, permSpec{rule: RulePrefix + "tool:" + t.Type, pattern: clean(t.Name, 200), decision: dec, file: t.File})
		}
	}
	if m.imp.Provider == Kubernetes && len(perms) == 0 && len(m.cat.ToolsOf(v.tool)) == 0 {
		mark(markerUnlisted, "nothing says what the workload can do", a.File)
	}

	ctx := &model.Context{Agent: aid, Servers: slices.Compact(slices.Sorted(slices.Values(toolServers)))}
	ctx.ActiveServers = slices.Clone(ctx.Servers)
	ctx.Common = model.Common{ID: cid, Kind: model.KindContext, Tenant: m.tenant, Confidence: model.Declared, Evidence: ev}

	if len(identities) > 0 {
		set(model.ModeCloudIdentity, lines(identities))
	}
	if shared {
		set(model.ModeCloudShared, "true")
	}
	if conditional > 0 {
		set(model.ModeCloudConditions, strconv.Itoa(conditional))
	}
	if len(unmapped) > 0 {
		var us []string
		for u := range unmapped {
			us = append(us, clean(u, 200))
		}
		slices.Sort(us)
		set(model.ModeCloudUnmapped, lines(us))
	}
	if len(linkedFrom) > 0 {
		slices.Sort(linkedFrom)
		set(model.ModeCloudLinked, lines(slices.Compact(linkedFrom)))
	}
	refs := slices.Clone(a.SecretRefs)
	slices.Sort(refs)
	if len(refs) > 0 {
		for i := range refs {
			refs[i] = clean(refs[i], 200)
		}
		set(model.ModeCloudSecrets, lines(slices.Compact(refs)))
	}
	m.exposure(a, ag, v)
	m.owner(a, ag)

	recs := []model.Record{ag, ctx}
	for _, cr := range m.credentials(a, aid) {
		recs = append(recs, cr)
	}
	seenPerm := map[model.ID]bool{}
	slices.SortStableFunc(perms, func(x, y permSpec) int {
		return cmp.Or(cmp.Compare(x.rule, y.rule), cmp.Compare(x.pattern, y.pattern), cmp.Compare(x.decision, y.decision), cmp.Compare(x.file, y.file))
	})
	for _, p := range perms {
		id := model.PermissionID(m.tenant, cid, ScopeKey(p.pattern), p.decision, p.rule)
		if seenPerm[id] {
			continue
		}
		seenPerm[id] = true
		pr := &model.Permission{Context: cid, Scope: model.ScopeManaged, Decision: p.decision, Rule: model.T(p.rule), ToolPattern: model.T(p.pattern)}
		pr.Common = model.Common{ID: id, Kind: model.KindPermission, Tenant: m.tenant, Confidence: model.Declared, Evidence: m.evidence(p.file)}
		recs = append(recs, pr)
	}
	m.recs = append(m.recs, recs...)
}

func (m *mapper) sortedTools(a Agent) []Tool {
	ts := slices.Clone(m.tools[a.Resource])
	slices.SortStableFunc(ts, func(x, y Tool) int {
		return cmp.Or(cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.Name, y.Name), cmp.Compare(x.Type, y.Type), cmp.Compare(x.Endpoint, y.Endpoint))
	})
	return ts
}

// toolAsks lists the identities every enabled tool of which asks a person first.
func (m *mapper) toolAsks(a Agent) map[string]bool {
	all, any := map[string]bool{}, map[string]bool{}
	for _, t := range m.tools[a.Resource] {
		if t.Identity == "" || t.Enabled == No {
			continue
		}
		k := strings.ToLower(t.Identity)
		any[k] = true
		if t.Approval != ApprovalAsk {
			all[k] = true
		}
	}
	out := map[string]bool{}
	for k := range any {
		out[k] = !all[k]
	}
	return out
}

func (m *mapper) addGrant(perms *[]permSpec, mark func(kind, what string, file int), g Grant, how, prefix string, dec model.Decision, conditional *int) {
	if len(g.Unreadable) > 0 {
		mark(markerUnreadable, "grant "+g.Action, g.File)
	}
	if g.Negated {
		mark(markerNegated, "everything except what a statement excludes", g.File)
	}
	if g.Conditional {
		*conditional++
	}
	if g.Action == "" {
		return
	}
	*perms = append(*perms, permSpec{rule: RulePrefix + how + ":" + prefix + g.Action, pattern: g.Resource, decision: dec, file: g.File})
}

// credentials turns the secrets found in an agent's environment into
// credential records. Only the name, a keyed fingerprint and a length class
// are known.
func (m *mapper) credentials(a Agent, aid model.ID) []*model.Credential {
	ss := slices.Clone(m.secrets[a.Resource])
	slices.SortFunc(ss, func(x, y Secret) int {
		return cmp.Or(cmp.Compare(x.KeyName, y.KeyName), cmp.Compare(x.Fingerprint, y.Fingerprint), cmp.Compare(x.File, y.File))
	})
	var out []*model.Credential
	seen := map[model.ID]bool{}
	for _, s := range ss {
		m.note(s.Where, "secret")
		id := model.CredentialID(m.tenant, aid, model.PlaceEnvLiteral, "", s.KeyName)
		if seen[id] {
			continue
		}
		seen[id] = true
		c := &model.Credential{Agent: aid, Place: model.PlaceEnvLiteral, KeyName: model.T(s.KeyName), KindGuess: s.KindGuess,
			Fingerprint: s.Fingerprint, LengthClass: model.LengthClass(s.LengthClass)}
		c.Common = model.Common{ID: id, Kind: model.KindCredential, Tenant: m.tenant, Confidence: model.Observed, Evidence: m.evidence(s.File)}
		out = append(out, c)
	}
	return out
}

// server records the remote MCP server a tool points at.
func (m *mapper) server(t Tool, cid model.ID) model.ID {
	u := mcpconf.SplitURL(t.Endpoint)
	tr := model.TransportHTTP
	if u.Scheme == "ws" || u.Scheme == "wss" {
		tr = model.TransportWS
	}
	id := model.McpRemoteID(m.tenant, tr, u.Scheme, u.Host, u.Port, u.Path)
	if u.Host == "" {
		id = model.NewID(m.tenant, model.KindMcpServer, string(tr), t.Endpoint)
	}
	s := m.servers[id]
	if s == nil {
		s = &model.McpServer{Name: model.T(clean(t.Name, 200)), Transport: tr, RemoteHost: model.T(u.Host), Scheme: u.Scheme, Pin: model.PinNotApplicable,
			Auth: mcpAuth(t.Auth)}
		s.Common = model.Common{ID: id, Kind: model.KindMcpServer, Tenant: m.tenant, Confidence: model.Declared, Evidence: m.evidence(t.File)}
		m.servers[id] = s
	} else if authRank(mcpAuth(t.Auth)) < authRank(s.Auth) {
		s.Auth = mcpAuth(t.Auth)
	}
	if !slices.Contains(s.UsedBy, cid) {
		s.UsedBy = append(s.UsedBy, cid)
		slices.Sort(s.UsedBy)
	}
	return id
}

func mcpAuth(a string) model.Auth {
	switch a {
	case AuthNone:
		return model.AuthNone
	case AuthKey, AuthIAM:
		return model.AuthHeader
	case AuthOAuth:
		return model.AuthOAuth
	}
	return model.AuthUnknown
}

// authRank orders readings of one server from the riskiest.
func authRank(a model.Auth) int {
	switch a {
	case model.AuthNone:
		return 0
	case model.AuthUnknown:
		return 1
	}
	return 2
}

// exposure records how an agent can be reached.
func (m *mapper) exposure(a Agent, ag *model.Agent, v verdict) {
	var expo []string
	auth := ""
	for _, e := range m.endpoints[a.Resource] {
		x := e.Exposure
		if x == "" {
			x = "unknown"
		}
		expo = append(expo, x)
		au := e.Authentication
		if au == "" {
			au = AuthUnknown
		}
		if auth == "" || endpointRank(au) < endpointRank(auth) {
			auth = au
		}
	}
	if a.HostNetwork == Yes {
		expo = append(expo, "host-network")
	}
	slices.Sort(expo)
	expo = slices.Compact(expo)
	if len(expo) > 0 {
		ag.Modes[model.ModeCloudExposure] = model.T(lines(expo))
	}
	if auth != "" {
		ag.Modes[model.ModeCloudEndpointAuth] = model.T(auth)
	}
	if v.kind == model.LocalAssistant && slices.Contains(expo, "public") {
		ag.Modes[model.ModeGatewayBind] = model.T("0.0.0.0")
		ag.Modes[model.ModeGatewayAuth] = model.T("unknown")
	}
}

func endpointRank(a string) int {
	switch a {
	case AuthNone:
		return 0
	case AuthUnknown:
		return 1
	}
	return 2
}

// ownerFrom ranks where a declaration came from: the resource, then what it
// sits in.
func ownerFrom(f string) int {
	switch f {
	case "resource":
		return 0
	case "role", "namespace", "project":
		return 1
	}
	return 2
}

// owner keeps what the files say about who owns an agent. Whether a value is
// a person is for the analysis to judge.
func (m *mapper) owner(a Agent, ag *model.Agent) {
	tags := slices.Clone(a.OwnerTags)
	slices.SortStableFunc(tags, func(x, y OwnerTag) int {
		return cmp.Or(cmp.Compare(ownerFrom(x.From), ownerFrom(y.From)), cmp.Compare(x.Name, y.Name), cmp.Compare(x.Value, y.Value))
	})
	var vals []string
	for _, t := range tags {
		if v := clean(t.Value, 200); v != "" && !slices.Contains(vals, v) && len(vals) < 5 {
			vals = append(vals, v)
		}
	}
	if len(vals) > 0 {
		ag.Modes[model.ModeCloudOwner] = model.T(lines(vals))
	}
	cs := slices.Clone(m.creators[strings.ToLower(a.Resource)])
	slices.SortFunc(cs, func(x, y Creator) int { return cmp.Or(cmp.Compare(x.Time, y.Time), cmp.Compare(x.User, y.User)) })
	for _, c := range cs {
		if u := clean(c.User, 200); u != "" {
			ag.Modes[model.ModeCloudCreator] = model.T(u)
			break
		}
	}
}
