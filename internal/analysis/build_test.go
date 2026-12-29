package analysis

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

const tenant = "example"

var now = time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC)

// world builder for synthetic records.
type bld struct {
	recs        []model.Record
	prev        *bld
	notes       []model.Note
	owners      []OwnerEntry
	authors     []Commit
	accepted    []Accepted
	registry    bool
	stale       []StaleEntry
	hostSources map[model.ID]map[model.ID]bool
	now, then   map[model.ID][]InstructionFile
}

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func ev(path string, line int, ptr string) model.Evidence {
	return model.Evidence{Source: model.SourceID(tenant, sha(path)), Path: model.T(path), Line: line, Pointer: model.T(ptr)}
}

func common(id model.ID, k model.Kind, e ...model.Evidence) model.Common {
	return model.Common{ID: id, Kind: k, Tenant: tenant, Confidence: model.Declared, Evidence: e}
}

func (b *bld) add(r model.Record) { b.recs = append(b.recs, r) }

func (b *bld) agent(tool string, kind model.AgentKind, user string, modes map[string]string) *model.Agent {
	host := model.HostID(tenant, "host-1")
	m := map[string]model.Text{}
	for k, v := range modes {
		m[k] = model.T(v)
	}
	path := "/home/" + user + "/." + tool + "/settings.json"
	if kind == model.CIAgent {
		path = ".github/workflows/agent.yml"
	}
	a := &model.Agent{Common: common(model.AgentID(tenant, host, tool, user, ""), model.KindAgent, ev(path, 1, "/")),
		Name: model.T(tool), AgentKind: kind, Tool: tool, Host: host, OSUser: model.T(user), Modes: m, Registry: model.RegistryNotCompared}
	b.add(a)
	return a
}

func (b *bld) ctx(a *model.Agent, project string, sb model.Sandbox) *model.Context {
	c := &model.Context{Common: common(model.ContextID(tenant, a.ID, project), model.KindContext, a.Evidence...),
		Agent: a.ID, Project: model.T(project), Sandbox: sb}
	a.Contexts = append(a.Contexts, c.ID)
	b.add(c)
	return c
}

// known marks the context's enabled servers as collected.
func known(a *model.Agent, c *model.Context) { a.Modes["mcp_state@"+string(c.ID)] = model.T("known") }

func (b *bld) stdio(c *model.Context, name, cmd string, args []string, pkg string, pin model.Pin) *model.McpServer {
	s := &model.McpServer{Common: common(model.McpStdioID(tenant, cmd, args...), model.KindMcpServer, ev("/home/alice/.mcp.json", 3, "/mcpServers/"+name)),
		Name: model.T(name), Transport: model.TransportStdio, Package: model.T(pkg), Pin: pin, Command: model.T(cmd), Args: model.Texts(args...)}
	c.Servers = append(c.Servers, s.ID)
	c.ActiveServers = append(c.ActiveServers, s.ID)
	b.add(s)
	return s
}

func (b *bld) remote(c *model.Context, name, scheme, host string, auth model.Auth) *model.McpServer {
	s := &model.McpServer{Common: common(model.McpRemoteID(tenant, model.TransportHTTP, scheme, host, "", "/mcp"), model.KindMcpServer, ev("/home/alice/.mcp.json", 9, "/mcpServers/"+name)),
		Name: model.T(name), Transport: model.TransportHTTP, Pin: model.PinNotApplicable, RemoteHost: model.T(host), Scheme: scheme, Auth: auth}
	c.Servers = append(c.Servers, s.ID)
	c.ActiveServers = append(c.ActiveServers, s.ID)
	b.add(s)
	return s
}

func (b *bld) perm(c *model.Context, scope model.Scope, d model.Decision, text string) *model.Permission {
	p := &model.Permission{Common: common(model.PermissionID(tenant, c.ID, string(scope), d, text), model.KindPermission, ev("/home/alice/.claude/settings.json", 5, "/permissions/"+string(d))),
		Context: c.ID, Scope: scope, Decision: d, Rule: model.T(text)}
	b.add(p)
	return p
}

func (b *bld) cred(owner model.ID, place model.Place, key, mode string, shared bool) *model.Credential {
	c := &model.Credential{Common: common(model.CredentialID(tenant, owner, place, "/home/alice/.config/app.json", key), model.KindCredential, ev("/home/alice/.config/app.json", 7, "/env/"+key)),
		Agent: owner, Place: place, KeyName: model.T(key), FileMode: mode, SharedFolder: shared}
	b.add(c)
	return c
}

func (b *bld) hook(c *model.Context, scope model.Scope, h model.Handler, event, cmd string) *model.Hook {
	x := &model.Hook{Common: common(model.HookID(tenant, c.ID, event, "", h, cmd), model.KindHook, ev("/home/alice/proj/.claude/settings.json", 11, "/hooks/"+event)),
		Context: c.ID, Event: model.T(event), Handler: h, Command: model.T(cmd), Scope: scope}
	b.add(x)
	return x
}

func (b *bld) skill(a *model.Agent, name, source string, scripts bool, digest string) *model.Skill {
	dir := "/home/alice/.claude/skills/" + name
	s := &model.Skill{Common: common(model.SkillID(tenant, a.ID, dir, digest), model.KindSkill, ev(dir+"/SKILL.md", 1, "/")),
		Name: model.T(name), Source: model.T(source), Dir: model.T(dir), Digest: digest, HasScripts: scripts, Agent: a.ID}
	b.add(s)
	return s
}

func (b *bld) capability(c *model.Context, cl model.Class, aut model.Autonomy, from string) *model.Capability {
	x := &model.Capability{Common: common(model.CapabilityID(tenant, c.ID, cl, model.ID(from)), model.KindCapability, ev("/home/alice/.openclaw/openclaw.json", 20, "/channels/"+from)),
		Context: c.ID, Class: cl, Autonomy: aut, Reach: model.ReachInternet}
	b.add(x)
	return x
}

var cat = func() *catalog.Catalog {
	c, err := catalog.Builtin()
	if err != nil {
		panic(err)
	}
	return c
}()

func (b *bld) input() Input {
	in := Input{Records: b.recs, Notes: b.notes, Catalog: cat, Weights: DefaultWeights(), Accepted: b.accepted, HostSources: b.hostSources, Instructions: b.now, PreviousInstructions: b.then,
		Owners: b.owners, Authors: b.authors, RegistryLoaded: b.registry, Stale: b.stale, Now: now}
	if b.prev != nil {
		in.Previous = b.prev.recs
	}
	return in
}

func (b *bld) run() Result { return Run(b.input()) }

// fixture is the file form of a builder, stored under testdata.
type fixture struct {
	Records        []json.RawMessage `json:"records"`
	Previous       []json.RawMessage `json:"previous,omitempty"`
	Notes          []model.Note      `json:"notes,omitempty"`
	Owners         []OwnerEntry      `json:"owners,omitempty"`
	Authors        []Commit          `json:"authors,omitempty"`
	Accepted       []Accepted        `json:"accepted,omitempty"`
	RegistryLoaded bool              `json:"registry_loaded,omitempty"`
	Stale          []StaleEntry      `json:"stale,omitempty"`
}

func raw(rs []model.Record) []json.RawMessage {
	var out []json.RawMessage
	for _, r := range rs {
		j, err := json.Marshal(r)
		if err != nil {
			panic(err)
		}
		out = append(out, j)
	}
	return out
}

func (b *bld) fixture() fixture {
	f := fixture{Records: raw(b.recs), Notes: b.notes, Owners: b.owners, Authors: b.authors, Accepted: b.accepted,
		RegistryLoaded: b.registry, Stale: b.stale}
	if b.prev != nil {
		f.Previous = raw(b.prev.recs)
	}
	return f
}

func decodeAll(ms []json.RawMessage) ([]model.Record, error) {
	var out []model.Record
	for _, m := range ms {
		r, err := model.DecodeRecord(m)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (f fixture) input() (Input, error) {
	recs, err := decodeAll(f.Records)
	if err != nil {
		return Input{}, err
	}
	prev, err := decodeAll(f.Previous)
	if err != nil {
		return Input{}, err
	}
	return Input{Records: recs, Previous: prev, Notes: f.Notes, Catalog: cat, Weights: DefaultWeights(), Accepted: f.Accepted,
		Owners: f.Owners, Authors: f.Authors, RegistryLoaded: f.RegistryLoaded, Stale: f.Stale, Now: now}, nil
}
