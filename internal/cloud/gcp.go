package cloud

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

const (
	gcpEngineAsset        = "aiplatform.googleapis.com/ReasoningEngine"
	gcpServiceAgentDomain = "gcp-sa-aiplatform-re.iam.gserviceaccount.com"
	gcpPrincipalPrefix    = "principal://.../resources/aiplatform/"
	gcpMaxOwnerTags       = 100
	gcpMaxIdentities      = 1000
	gcpAgentsMarker       = "gcp-agents"
)

// gcpEngine is the three parts of a reasoning engine name.
type gcpEngine struct{ project, loc, id string }

func (e gcpEngine) path() string {
	return "projects/" + e.project + "/locations/" + e.loc + "/reasoningEngines/" + e.id
}

func gcpName(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == ':':
		default:
			return false
		}
	}
	return true
}

// parseEngine reads projects/P/locations/L/reasoningEngines/ID. With exact
// false, more segments after the ID are allowed (an operation of the engine).
func parseEngine(name string, exact bool) (gcpEngine, bool) {
	seg := strings.Split(name, "/")
	if len(seg) < 6 || exact && len(seg) != 6 || seg[0] != "projects" || seg[2] != "locations" || seg[4] != "reasoningEngines" {
		return gcpEngine{}, false
	}
	if !gcpName(seg[1]) || !gcpName(seg[3]) || !gcpName(seg[5]) {
		return gcpEngine{}, false
	}
	return gcpEngine{seg[1], seg[3], seg[5]}, true
}

// gcpNames are the names seen so far on an agent that is listed more than once.
type gcpNames struct{ env, ref map[string]bool }

func addNames(set map[string]bool, list []string, add []string) []string {
	for _, n := range add {
		if !set[n] {
			set[n] = true
			list = append(list, n)
		}
	}
	return list
}

type gcpState struct {
	id, number  string
	agentIdx    map[string]int
	fromAgents  map[string]bool
	bindings    []gcpBinding
	roles       map[string]*gcpRole
	policyGiven bool
	rolesGiven  bool
	ownerCut    int
	createSeen  int
	creatorSeen map[string]bool
	names       map[string]*gcpNames
	err         error
}

func (r *reader) readGCP() error {
	st := &gcpState{agentIdx: map[string]int{}, fromAgents: map[string]bool{}, roles: map[string]*gcpRole{}, creatorSeen: map[string]bool{}, names: map[string]*gcpNames{}}
	st.policyGiven = len(r.by[GCPPolicy]) > 0
	st.rolesGiven = len(r.by[GCPRoles]) > 0
	steps := []struct {
		kind Kind
		read func(*fileData, *gcpState) error
	}{
		{GCPProject, r.gcpProject}, {GCPAgents, r.gcpAgents}, {GCPAssets, r.gcpAssets}, {GCPRoles, r.gcpRoles},
		{GCPPolicy, r.gcpPolicy}, {GCPEvents, r.gcpEvents},
	}
	for _, s := range steps {
		for _, f := range r.by[s.kind] {
			if err := s.read(f, st); err != nil {
				return err
			}
			if st.err != nil {
				return st.err
			}
			if err := f.requiredCheck(string(s.kind)); err != nil {
				return err
			}
		}
		joinChains(r.by[s.kind])
	}
	return r.gcpFinish(st)
}

// joinChains lets a last page in one file end the same group in another file of the kind.
func joinChains(files []*fileData) {
	ended := map[string]bool{}
	for _, f := range files {
		for k, c := range f.chains {
			if c.last > 0 {
				ended[k] = true
			}
		}
	}
	for _, f := range files {
		for k, c := range f.chains {
			if ended[k] && c.last == 0 {
				c.last++
			}
		}
	}
}

// checkProject refuses a project that is neither the account's ID nor its number.
func (st *gcpState) checkProject(f *fileData, what, project string) error {
	if project == st.id || project == st.number {
		return nil
	}
	return refuse(f, CodeAccount, "%s names another project", what)
}

// checkName checks the project of a name that starts with projects/; storage names use _.
func (st *gcpState) checkName(f *fileData, what, name string) error {
	rest, ok := strings.CutPrefix(name, "projects/")
	if !ok {
		return nil
	}
	project, _, _ := strings.Cut(rest, "/")
	if project == "_" {
		return nil
	}
	return st.checkProject(f, what, project)
}

// roots returns the elements of a list document, of an object that holds them under key, or the object itself.
func (f *fileData) roots(doc node, key string) (items []node, wrapper node, err error) {
	switch {
	case doc != nil && doc.Kind == parse.List:
		return f.items(doc), nil, nil
	case doc != nil && doc.Kind == parse.Map:
		if f.errorShape(doc) {
			return nil, nil, refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		if v := f.get(doc, key); v != nil {
			if v.Kind != parse.List {
				return nil, nil, refuse(f, CodeMalformed, "%s is not a list", key)
			}
			return f.items(v), doc, nil
		}
		return []node{doc}, nil, nil
	}
	return nil, nil, refuse(f, CodeMalformed, "a document is neither an object nor a list: it is %s", kindOf(doc))
}

// gcpMarker reports whether a page has a token; a token of the wrong kind counts.
func (c *cur) gcpMarker(page node) bool {
	v := c.f.get(page, "nextPageToken")
	switch {
	case v == nil:
		return false
	case v.Kind == parse.String && !v.Cut:
		return v.Value != ""
	}
	c.flag("nextPageToken")
	return true
}

// strNum reads a member that is text or a number written as digits.
func (c *cur) strNum(n node, key string) string {
	v := c.f.get(n, key)
	if v == nil {
		return ""
	}
	if v.Cut || v.Kind != parse.String && v.Kind != parse.Number {
		c.flag(key)
		return ""
	}
	return v.Value
}

func (r *reader) gcpProject(f *fileData, st *gcpState) error {
	for _, doc := range f.docs {
		items, _, err := f.roots(doc, "projects")
		if err != nil {
			return err
		}
		for _, p := range items {
			c := f.cur()
			id, num := c.str(p, "projectId"), c.strNum(p, "projectNumber")
			f.element(id != "" && num != "")
			if id != "" && id != r.opt.Account {
				return refuse(f, CodeAccount, "gcp-project names a project that is not the account")
			}
			if id == "" || num == "" {
				r.skip(GCPProject)
				continue
			}
			if strings.Trim(num, "0123456789") != "" {
				return refuse(f, CodeMalformed, "the project number is not a number")
			}
			if st.number != "" && st.number != num {
				return refuse(f, CodeAccount, "gcp-project gives two project numbers")
			}
			st.id, st.number = id, num
		}
	}
	if st.number == "" {
		return refuse(f, CodeMissingField, "gcp-project names no project")
	}
	return nil
}

// engine checks an engine name against the account and gives its project as a number.
func (r *reader) engine(f *fileData, st *gcpState, what, name string, exact bool) (gcpEngine, bool, error) {
	e, ok := parseEngine(name, exact)
	if !ok {
		if strings.HasPrefix(name, "projects/") {
			if err := st.checkName(f, what, name); err != nil {
				return e, false, err
			}
		}
		return e, false, nil
	}
	if err := st.checkProject(f, what, e.project); err != nil {
		return e, false, err
	}
	e.project = st.number
	return e, true, nil
}

func (r *reader) gcpAgents(f *fileData, st *gcpState) error {
	for _, doc := range f.docs {
		if f.errorShape(doc) {
			return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		of, resp, err := f.envelope(doc)
		if err != nil {
			return err
		}
		if f.errorShape(resp) {
			return refuse(f, CodeNotExport, "the response is a vendor error, not an export")
		}
		if resp.Kind != parse.Map {
			return refuse(f, CodeMalformed, "a response is %s, not an object", kindOf(resp))
		}
		r.loc(of)
		c := f.cur()
		engines := f.get(resp, "reasoningEngines")
		marked := c.gcpMarker(resp)
		switch {
		case engines != nil && engines.Kind != parse.List:
			return refuse(f, CodeMalformed, "reasoningEngines is %s, not a list", kindOf(engines))
		case engines == nil && len(resp.Entries) > 0 && !(len(resp.Entries) == 1 && resp.Entries[0].Key == "nextPageToken"):
			return refuse(f, CodeMissingField, "a response has no reasoningEngines list; an empty region is {}")
		}
		f.page(of, marked)
		for _, e := range f.items(engines) {
			ec := f.cur()
			name := ec.str(e, "name")
			f.element(name != "")
			if name == "" {
				r.skip(GCPAgents)
				continue
			}
			eng, ok, err := r.engine(f, st, "an agent name", name, true)
			if err != nil {
				return err
			}
			if !ok {
				return refuse(f, CodeMalformed, "an agent name is not a reasoning engine name")
			}
			a := r.gcpAgent(f, st, ec, e, eng)
			a.Where = ec.where()
			r.putGCP(st, a, true)
			if st.err != nil {
				return st.err
			}
		}
	}
	return nil
}

func (r *reader) gcpAgent(f *fileData, st *gcpState, c *cur, e node, eng gcpEngine) Agent {
	res := eng.path()
	a := Agent{Resource: res, Type: TypeVertexEngine, Name: c.str(e, "displayName"), Location: eng.loc, State: StateEnabled}
	if a.Name == "" {
		a.Name = eng.id
	}
	labels := c.strMap(e, "labels")
	a.OwnerTags = ownerTags(labels, "resource")
	a.Repo = repoTag(labels)
	c.str(e, "createTime")
	spec := c.obj(e, "spec")
	c.str(spec, "agentFramework")
	sa, kind := c.str(spec, "serviceAccount"), c.str(spec, "identityType")
	dep := c.obj(spec, "deploymentSpec")
	var vars []pair
	for _, ev := range c.list(dep, "env") {
		name, val := c.str(ev, "name"), c.str(ev, "value")
		if name == "" {
			c.flag("env")
			continue
		}
		vars = append(vars, pair{name, val})
	}
	a.EnvNames = r.envSecrets(f, res, vars)
	for _, se := range c.list(dep, "secretEnv") {
		name := c.str(se, "name")
		ref := c.obj(se, "secretRef")
		c.str(ref, "secret")
		c.str(ref, "version")
		if name == "" {
			c.flag("secretEnv")
			continue
		}
		a.SecretRefs = append(a.SecretRefs, name)
	}
	if sa != "" {
		a.Identities = append(a.Identities, Identity{ID: sa, How: HowRole})
	}
	switch kind {
	case "AGENT_IDENTITY":
		a.Identities = append(a.Identities, Identity{ID: gcpPrincipalPrefix + res, How: HowRole})
	case "", "IDENTITY_TYPE_UNSPECIFIED", "SERVICE_ACCOUNT":
	default:
		c.flag("identityType")
	}
	if len(a.Identities) == 0 {
		a.Identities = []Identity{{ID: "service-" + st.number + "@" + gcpServiceAgentDomain, How: HowRole}}
	}
	return a
}

// putGCP adds an agent row or joins it with the row of the same resource; own is true for gcp-agents.
func (r *reader) putGCP(st *gcpState, a Agent, own bool) {
	rows := &r.imp.Rows
	i, ok := st.agentIdx[a.Resource]
	if !ok {
		if len(a.OwnerTags) > gcpMaxOwnerTags {
			st.ownerCut += len(a.OwnerTags) - gcpMaxOwnerTags
			a.OwnerTags = a.OwnerTags[:gcpMaxOwnerTags]
		}
		a.EnvNames, a.SecretRefs = dedupe(a.EnvNames), dedupe(a.SecretRefs)
		rows.Agents = append(rows.Agents, a)
		st.checkAgent(&rows.Agents[len(rows.Agents)-1])
		st.agentIdx[a.Resource] = len(rows.Agents) - 1
		st.fromAgents[a.Resource] = own
		r.loc(a.Location)
		return
	}
	o := &rows.Agents[i]
	if own {
		for _, id := range a.Identities {
			if !slices.ContainsFunc(o.Identities, func(x Identity) bool { return x.ID == id.ID && x.How == id.How }) {
				o.Identities = append(o.Identities, id)
			}
		}
		n := st.names[a.Resource]
		if n == nil {
			n = &gcpNames{env: map[string]bool{}, ref: map[string]bool{}}
			for _, x := range o.EnvNames {
				n.env[x] = true
			}
			for _, x := range o.SecretRefs {
				n.ref[x] = true
			}
			st.names[a.Resource] = n
		}
		o.EnvNames = addNames(n.env, o.EnvNames, a.EnvNames)
		o.SecretRefs = addNames(n.ref, o.SecretRefs, a.SecretRefs)
		st.checkAgent(o)
	}
	if o.Name == gcpLastSegment(o.Resource) && a.Name != gcpLastSegment(a.Resource) {
		o.Name = a.Name
	}
	if o.Repo == "" {
		o.Repo = a.Repo
	}
	for _, t := range a.OwnerTags {
		if slices.Contains(o.OwnerTags, t) {
			continue
		}
		if len(o.OwnerTags) >= gcpMaxOwnerTags {
			st.ownerCut++
			continue
		}
		o.OwnerTags = append(o.OwnerTags, t)
	}
	for _, u := range a.Unreadable {
		if u == gcpAgentsMarker && st.fromAgents[a.Resource] {
			continue
		}
		if !slices.Contains(o.Unreadable, u) && len(o.Unreadable) < MaxUnreadable {
			o.Unreadable = append(o.Unreadable, u)
		}
	}
}

// checkAgent refuses an agent that the stored format cannot hold.
func (st *gcpState) checkAgent(a *Agent) {
	switch {
	case len(a.EnvNames) > MaxRows || len(a.SecretRefs) > MaxRows:
		st.err = &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("an agent has %d environment names; the limit is %d", max(len(a.EnvNames), len(a.SecretRefs)), MaxRows)}
	case len(a.Identities) > gcpMaxIdentities:
		st.err = &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("an agent has %d identities; the limit is %d", len(a.Identities), gcpMaxIdentities)}
	}
}

func gcpLastSegment(s string) string {
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		return s[i+1:]
	}
	return s
}

func (r *reader) gcpAssets(f *fileData, st *gcpState) error {
	for _, doc := range f.docs {
		items, wrap, err := f.roots(doc, "results")
		if err != nil {
			return err
		}
		if wrap != nil {
			f.page("", f.cur().gcpMarker(wrap))
		}
		for _, as := range items {
			c := f.cur()
			name, typ := c.str(as, "name"), c.str(as, "assetType")
			f.element(name != "" && typ != "")
			if name == "" || typ == "" {
				r.skip(GCPAssets)
				continue
			}
			bare := name
			if rest, ok := strings.CutPrefix(name, "//"); ok {
				_, bare, _ = strings.Cut(rest, "/")
			}
			if err := st.checkName(f, "an asset name", bare); err != nil {
				return err
			}
			if p := c.str(as, "project"); strings.HasPrefix(p, "projects/") {
				if err := st.checkName(f, "an asset project", p); err != nil {
					return err
				}
			} else if p != "" {
				c.flag("project")
			}
			display := c.str(as, "displayName")
			c.str(as, "location")
			labels := c.strMap(as, "labels")
			c.str(as, "state")
			if typ != gcpEngineAsset {
				continue
			}
			eng, ok, err := r.engine(f, st, "an asset name", bare, true)
			if err != nil {
				return err
			}
			if !ok {
				return refuse(f, CodeMalformed, "a reasoning engine asset has no engine name")
			}
			a := Agent{Resource: eng.path(), Type: TypeVertexEngine, Name: display, Location: eng.loc, State: StateUnknown,
				OwnerTags: ownerTags(labels, "resource"), Repo: repoTag(labels), Unreadable: []string{gcpAgentsMarker}}
			if a.Name == "" {
				a.Name = eng.id
			}
			a.Unreadable = append(a.Unreadable, c.bad...)
			a.Where = Where{File: f.idx, Unreadable: a.Unreadable}
			r.putGCP(st, a, false)
			if st.err != nil {
				return st.err
			}
		}
	}
	return nil
}

func (r *reader) gcpEvents(f *fileData, st *gcpState) error {
	for _, doc := range f.docs {
		items, wrap, err := f.roots(doc, "entries")
		if err != nil {
			return err
		}
		if wrap != nil {
			f.page("", f.cur().gcpMarker(wrap))
		}
		for _, ev := range items {
			c := f.cur()
			pp := c.obj(ev, "protoPayload")
			f.element(pp != nil)
			if pp == nil {
				r.skip(GCPEvents)
				continue
			}
			method, resName := c.str(pp, "methodName"), c.str(pp, "resourceName")
			respName := c.str(c.obj(pp, "response"), "name")
			user := c.str(c.obj(pp, "authenticationInfo"), "principalEmail")
			when := c.str(ev, "timestamp")
			for _, n := range []string{resName, respName} {
				if err := st.checkName(f, "an event resource", n); err != nil {
					return err
				}
			}
			if !strings.Contains(method, "CreateReasoningEngine") {
				continue
			}
			st.createSeen++
			var eng gcpEngine
			found := false
			for _, n := range []string{resName, respName} {
				if found {
					break
				}
				e, ok, err := r.engine(f, st, "an event resource", n, false)
				if err != nil {
					return err
				}
				eng, found = e, ok
			}
			if !found || user == "" || strings.HasSuffix(strings.ToLower(user), ".gserviceaccount.com") {
				continue
			}
			key := strings.Join([]string{eng.path(), user, when}, "\x00")
			if st.creatorSeen[key] {
				continue
			}
			st.creatorSeen[key] = true
			r.imp.Rows.Creators = append(r.imp.Rows.Creators, Creator{Where: Where{File: f.idx}, Resource: eng.path(), User: user, Time: when})
		}
	}
	return nil
}
