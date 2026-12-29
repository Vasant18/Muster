package cloud

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// azMaxPrincipals bounds the identities one project may name.
const azMaxPrincipals = 32

type azProject struct {
	principals []string
	unsure     bool // the identity could not be read, or has more principals than are kept
	tags       []pair
}

// azRole is a role definition: every definition with one name is joined.
type azRole struct {
	name    string
	actions []string
	data    []string
	negated bool // NotActions or NotDataActions exist and are not evaluated
	broken  bool // a member could not be read
	file    int
	bad     []string
}

type azState struct {
	accounts   map[string][]pair // lower-case account ID -> owner and repository tags
	projects   map[string]*azProject
	examined   map[string]bool // projects that an azure-agents group names
	noCover    map[string]bool // projects with an element or page that could not be read
	agentIdx   map[string]int
	toolIdx    map[string]int
	principals map[string]bool // lower-case principal IDs of the agents' identities
	roles      map[string]*azRole
	roleByID   map[string]*azRole
	unresolved map[string]bool
	seen       map[string]bool
	assigns    bool // an azure-role-assignments file was given
	defs       bool // an azure-role-definitions file was given
	badAssign  int
	badPages   int
	missing    int
	negated    map[string]bool
	overTools  bool
	grants     int
	err        error
}

func (r *reader) readAzure() error {
	st := &azState{accounts: map[string][]pair{}, projects: map[string]*azProject{}, examined: map[string]bool{},
		noCover: map[string]bool{}, agentIdx: map[string]int{}, toolIdx: map[string]int{}, principals: map[string]bool{},
		roles: map[string]*azRole{}, roleByID: map[string]*azRole{}, unresolved: map[string]bool{}, seen: map[string]bool{},
		negated: map[string]bool{}}
	st.assigns = len(r.by[AzureRoleAssignments]) > 0
	st.defs = len(r.by[AzureRoleDefinitions]) > 0
	steps := []struct {
		kind Kind
		read func(*fileData, *azState) error
	}{
		{AzureAccounts, r.azAccounts}, {AzureProjects, r.azProjects}, {AzureRoleDefinitions, r.azDefinitions},
		{AzureAgents, r.azAgents}, {AzureRoleAssignments, r.azAssignments},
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
	}
	return r.azFinish(st)
}

func azSubscription(id string) (string, bool) {
	p := strings.Split(id, "/")
	if len(p) >= 3 && p[0] == "" && strings.EqualFold(p[1], "subscriptions") && p[2] != "" {
		return p[2], true
	}
	return "", false
}

// azCheckID refuses a resource ID that is not in the subscription the operator named.
func (r *reader) azCheckID(f *fileData, what, id string) error {
	sub, ok := azSubscription(id)
	switch {
	case !ok:
		return refuse(f, CodeMalformed, "%s is not an Azure resource ID", what)
	case !strings.EqualFold(sub, r.opt.Account):
		return refuse(f, CodeAccount, "%s names another subscription", what)
	}
	return nil
}

const azMgPrefix = "/providers/microsoft.management/managementgroups/"

// azCheckScope allows the inherited scopes (root, management group) and none outside the subscription.
func (r *reader) azCheckScope(f *fileData, scope string) error {
	if scope == "/" {
		return nil
	}
	if l := strings.ToLower(scope); strings.HasPrefix(l, azMgPrefix) {
		if rest := l[len(azMgPrefix):]; rest != "" && !strings.Contains(rest, "/") {
			return nil
		}
	}
	return r.azCheckID(f, "an assignment scope", scope)
}

// azItems reads a list document: an array, an object with value and nextLink, or one element.
func (r *reader) azItems(f *fileData, doc node, single string) ([]node, error) {
	if f.errorShape(doc) {
		return nil, refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
	}
	c := f.cur()
	switch {
	case doc.Kind == parse.List:
		return f.items(doc), nil
	case doc.Kind == parse.Map && f.get(doc, "value") != nil:
		items := c.list(doc, "value")
		marked := false
		if v := f.get(doc, "nextLink"); v != nil {
			marked = v.Kind != parse.String || v.Cut || v.Value != ""
		}
		f.page("", marked)
		if f.get(doc, "value").Kind != parse.List {
			f.element(false)
		}
		return items, nil
	case doc.Kind == parse.Map && f.get(doc, single) != nil:
		f.page("", false)
		return []node{doc}, nil
	}
	f.element(false)
	return nil, nil
}

// keepTags keeps the tags that name an owner or a repository.
func keepTags(tags []pair) []pair {
	var out []pair
	for _, t := range tags {
		if _, ok := ownerKey(t.k); ok || strings.EqualFold(strings.TrimSpace(t.k), "muster-repo") {
			out = append(out, t)
		}
	}
	return out
}

func (r *reader) azAccounts(f *fileData, st *azState) error {
	for _, doc := range f.docs {
		items, err := r.azItems(f, doc, "id")
		if err != nil {
			return err
		}
		for _, it := range items {
			c := f.cur()
			id := c.str(it, "id")
			f.element(id != "")
			if id == "" {
				r.skip(AzureAccounts)
				continue
			}
			if err := r.azCheckID(f, "an account ID", id); err != nil {
				return err
			}
			c.str(it, "name")
			c.str(it, "kind")
			c.str(it, "location")
			c.str(c.obj(it, "identity"), "principalId")
			key := strings.ToLower(id)
			st.accounts[key] = append(st.accounts[key], keepTags(c.strMap(it, "tags"))...)
		}
	}
	return nil
}

func (r *reader) azProjects(f *fileData, st *azState) error {
	for _, doc := range f.docs {
		items, err := r.azItems(f, doc, "id")
		if err != nil {
			return err
		}
		for _, it := range items {
			c := f.cur()
			id := c.str(it, "id")
			f.element(id != "")
			if id == "" {
				r.skip(AzureProjects)
				continue
			}
			if err := r.azCheckID(f, "a project ID", id); err != nil {
				return err
			}
			c.str(it, "name")
			c.str(it, "location")
			c.str(c.obj(it, "systemData"), "createdBy")
			principal := strings.ToLower(c.str(c.obj(it, "identity"), "principalId"))
			key := strings.ToLower(id)
			p := st.projects[key]
			if p == nil {
				p = &azProject{}
				st.projects[key] = p
			}
			if slices.Contains(c.bad, "identity") || slices.Contains(c.bad, "principalId") {
				p.unsure = true
			}
			switch {
			case principal == "" || slices.Contains(p.principals, principal):
			case len(p.principals) >= azMaxPrincipals:
				p.unsure = true
			default:
				p.principals = append(p.principals, principal)
			}
			p.tags = append(p.tags, keepTags(c.strMap(it, "tags"))...)
		}
	}
	return nil
}

func (r *reader) azDefinitions(f *fileData, st *azState) error {
	for _, doc := range f.docs {
		items, err := r.azItems(f, doc, "name")
		if err != nil {
			return err
		}
		for _, it := range items {
			c := f.cur()
			id := strings.ToLower(c.str(it, "name"))
			f.element(id != "")
			if id == "" {
				r.skip(AzureRoleDefinitions)
				continue
			}
			roleName := c.str(it, "roleName")
			c.str(it, "roleType")
			key := strings.ToLower(roleName)
			if key == "" {
				key = "id:" + id
			}
			role := st.roles[key]
			if role == nil {
				role = &azRole{name: roleName, file: f.idx}
				st.roles[key] = role
			}
			st.roleByID[id] = role
			for _, p := range c.list(it, "permissions") {
				role.actions = append(role.actions, c.strs(p, "actions")...)
				role.data = append(role.data, c.strs(p, "dataActions")...)
				for _, k := range []string{"notActions", "notDataActions"} {
					if v := f.get(p, k); v != nil && (v.Kind != parse.List || len(v.Items) > 0) {
						role.negated = true
					}
					c.strs(p, k)
				}
			}
			if len(c.bad) > 0 {
				role.broken = true
				role.bad = capList(dedupe(append(role.bad, c.bad...)), MaxUnreadable)
			}
		}
	}
	for _, role := range st.roles {
		role.actions, role.data = dedupe(role.actions), dedupe(role.data)
	}
	return nil
}

// azPutAgent adds an agent row, or joins it with the row of the same resource.
func (r *reader) azPutAgent(st *azState, a Agent) {
	rows := &r.imp.Rows
	i, ok := st.agentIdx[a.Resource]
	if !ok {
		rows.Agents = append(rows.Agents, a)
		st.agentIdx[a.Resource] = len(rows.Agents) - 1
		return
	}
	o := &rows.Agents[i]
	switch {
	case o.State == a.State:
	case o.State == StateEnabled || a.State == StateEnabled:
		o.State = StateEnabled
	default:
		o.State = StateUnknown
	}
	for _, id := range a.Identities {
		if !slices.ContainsFunc(o.Identities, func(x Identity) bool { return x.ID == id.ID && x.How == id.How }) {
			o.Identities = append(o.Identities, id)
		}
	}
	o.OwnerTags = append(o.OwnerTags, a.OwnerTags...)
	o.Images = dedupe(append(o.Images, a.Images...))
	o.EnvNames = dedupe(append(o.EnvNames, a.EnvNames...))
	o.Unreadable = capList(dedupe(append(o.Unreadable, a.Unreadable...)), MaxUnreadable)
	if o.Repo == "" {
		o.Repo = a.Repo
	}
}

func capList(l []string, n int) []string {
	if len(l) > n {
		return l[:n]
	}
	return l
}

func azAgentState(status string) string {
	switch strings.ToLower(status) {
	case "":
		return StateUnknown
	case "disabled", "inactive", "stopped", "deleting", "deleted", "failed", "error":
		return StateDisabled
	}
	return StateEnabled
}

func (r *reader) azAgents(f *fileData, st *azState) error {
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
		if err := r.azCheckID(f, "an of project", of); err != nil {
			return err
		}
		key := strings.ToLower(of)
		proj := st.projects[key]
		if proj == nil {
			return refuse(f, CodeAccount, "an of project is not listed in azure-projects")
		}
		st.examined[key] = true
		c := f.cur()
		more := false
		if v := f.get(resp, "has_more"); v != nil {
			if v.Kind == parse.Bool {
				more = v.Value == "true"
			} else {
				c.flag("has_more")
				more = true
			}
		}
		f.page(key, more)
		f.get(resp, "first_id")
		f.get(resp, "last_id")
		data := c.list(resp, "data")
		if resp.Kind != parse.Map || f.get(resp, "data") == nil || slices.Contains(c.bad, "data") {
			f.element(false)
			st.badPages++
			st.noCover[key] = true
			continue
		}
		for _, ag := range data {
			if err := r.azAgent(f, st, key, proj, ag, c.bad); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *reader) azAgent(f *fileData, st *azState, key string, proj *azProject, ag node, pageBad []string) error {
	c := f.cur()
	name := c.str(ag, "name")
	f.element(name != "")
	if name == "" {
		r.skip(AzureAgents)
		st.noCover[key] = true
		return nil
	}
	resource := key + "/agents/" + name
	if len(resource) > MaxString {
		return refuse(f, CodeTooLarge, "an agent resource ID is %d bytes; the limit is %d", len(resource), MaxString)
	}
	a := Agent{Resource: resource, Type: TypeAzureFoundry, Name: name, Location: key, State: azAgentState(c.str(ag, "state"))}
	c.str(ag, "id")
	f.get(ag, "agent_endpoint")
	ver := c.obj(c.obj(ag, "versions"), "latest")
	meta := c.strMap(ver, "metadata")
	f.get(ver, "created_at")
	def := c.obj(ver, "definition")
	c.str(def, "kind")
	c.str(def, "model")
	tools := c.list(def, "tools")
	hasTools := len(tools) > 0 || slices.Contains(c.bad, "tools") || slices.Contains(c.bad, "definition")
	if img := c.str(c.obj(def, "container_configuration"), "image"); img != "" {
		a.Images = []string{img}
	}
	a.EnvNames = r.envSecrets(f, resource, c.strMap(def, "environment_variables"))
	for _, t := range tools {
		r.azTool(f, st, resource, t)
	}
	own, unsure := "", false
	if ii := f.get(ag, "instance_identity"); ii != nil {
		if ii.Kind != parse.Map {
			c.flag("instance_identity")
		}
		own = strings.ToLower(c.str(ii, "principal_id"))
		unsure = slices.Contains(c.bad, "instance_identity") || slices.Contains(c.bad, "principal_id")
	}
	a.Identities = r.azIdentities(st, proj, key, resource, own, unsure, hasTools)
	a.OwnerTags = append(ownerTags(meta, "resource"), ownerTags(proj.tags, "project")...)
	a.OwnerTags = append(a.OwnerTags, ownerTags(st.accounts[azAccountOf(key)], "account")...)
	a.Repo = repoTag(meta)
	if a.Repo == "" {
		a.Repo = repoTag(proj.tags)
	}
	if a.Repo == "" {
		a.Repo = repoTag(st.accounts[azAccountOf(key)])
	}
	a.Where = Where{File: f.idx, Unreadable: capList(dedupe(append(slices.Clone(c.bad), pageBad...)), MaxUnreadable)}
	r.azPutAgent(st, a)
	return nil
}

// azAccountOf is the account part of a lower-case project ID.
func azAccountOf(project string) string {
	if i := strings.LastIndex(project, "/projects/"); i >= 0 {
		return project[:i]
	}
	return ""
}

// azIdentities lists who an agent acts as; an identity that cannot be read stays as an unresolved one.
func (r *reader) azIdentities(st *azState, proj *azProject, key, resource, own string, unsure, hasTools bool) []Identity {
	var ids []Identity
	real := func(p, how string) {
		st.principals[p] = true
		ids = append(ids, Identity{ID: p, How: how})
	}
	project := func(how string) {
		for _, p := range proj.principals {
			real(p, how)
		}
		if len(proj.principals) == 0 || proj.unsure {
			ids = append(ids, Identity{ID: key, How: how, Resolved: Unknown})
		}
	}
	switch {
	case own != "":
		real(own, HowRole)
		if hasTools {
			project(HowTool)
			st.overTools = true
		}
	default:
		if unsure {
			ids = append(ids, Identity{ID: resource, How: HowRole, Resolved: Unknown})
		}
		project(HowRole)
		if unsure && hasTools {
			project(HowTool)
		}
	}
	return ids
}

var azToolKinds = map[string]string{
	"mcp": ToolMCP, "toolbox": ToolMCP,
	"code_interpreter": ToolCode, "shell": ToolCode, "local_shell": ToolCode, "apply_patch": ToolCode,
	"computer_use_preview": ToolBrowser, "browser_automation": ToolBrowser, "browser_automation_preview": ToolBrowser,
	"file_search": ToolKnowledge, "azure_ai_search": ToolKnowledge, "sharepoint_grounding_preview": ToolKnowledge,
	"fabric_dataagent_preview": ToolKnowledge, "fabric_iq_preview": ToolKnowledge, "work_iq_preview": ToolKnowledge,
	"web_search": ToolSearch, "web_search_preview": ToolSearch, "bing_grounding": ToolSearch, "bing_custom_search_preview": ToolSearch,
	"function": ToolFunction, "azure_function": ToolFunction, "openapi": ToolOpenAPI, "a2a": ToolAgent,
}

// azCredentialHeader says from the name alone whether a header carries a credential.
func azCredentialHeader(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "authorization", "proxy-authorization", "x-api-key", "api-key", "apikey", "ocp-apim-subscription-key":
		return true
	}
	return strings.HasSuffix(n, "-key") || strings.Contains(n, "token") || strings.Contains(n, "auth") ||
		strings.Contains(n, "secret") || strings.Contains(n, "password")
}

func (r *reader) azTool(f *fileData, st *azState, agent string, t node) {
	c := f.cur()
	typ := c.str(t, "type")
	if t.Kind != parse.Map {
		c.flag("tools")
	}
	tool := Tool{Agent: agent, Name: c.str(t, "name"), Type: typ, Enabled: Yes, Approval: ApprovalNone}
	kind, ok := azToolKinds[strings.ToLower(typ)]
	if !ok {
		kind = ToolOther
		if typ == "" {
			tool.Type = "untyped"
		}
	}
	tool.Kind = kind
	if kind == ToolMCP {
		tool.Endpoint = c.str(t, "server_url")
		label := c.str(t, "server_label")
		if tool.Name == "" {
			tool.Name = label
		}
		if strings.EqualFold(typ, "toolbox") || strings.Contains(strings.ToLower(tool.Endpoint), "/toolboxes/") {
			tool.Type = "toolbox"
		}
		if v := f.get(t, "require_approval"); v != nil {
			switch {
			case v.Kind == parse.String && !v.Cut:
				if strings.EqualFold(v.Value, "always") {
					tool.Approval = ApprovalAsk
				}
			default:
				c.flag("require_approval")
			}
		}
		tool.Auth = r.azMCPAuth(f, c, t, agent)
		if tool.Type == "toolbox" && tool.Auth == AuthNone {
			tool.Auth = AuthUnknown
		}
	}
	if tool.Name == "" {
		tool.Name = tool.Type
	}
	tool.Where = c.where()
	r.azAddTool(st, tool)
}

// azMCPAuth reads authentication from a literal credential or a connection; with neither the call is unauthenticated.
func (r *reader) azMCPAuth(f *fileData, c *cur, t node, agent string) string {
	headers := c.strMap(t, "headers")
	r.envSecrets(f, agent, headers)
	auth := ""
	if v := f.get(t, "authorization"); v != nil {
		auth = AuthOAuth
		if v.Kind == parse.String && !v.Cut {
			r.envSecrets(f, agent, []pair{{"authorization", v.Value}})
		} else {
			c.flag("authorization")
		}
	}
	if auth == "" && slices.ContainsFunc(headers, func(p pair) bool { return azCredentialHeader(p.k) }) {
		auth = AuthKey
	}
	conn := c.str(t, "project_connection_id")
	switch {
	case auth != "":
		return auth
	case conn != "" || slices.Contains(c.bad, "project_connection_id") || slices.Contains(c.bad, "headers"):
		return AuthUnknown
	}
	return AuthNone
}

// azAddTool adds a tool row once: a tool seen again keeps the looser approval.
func (r *reader) azAddTool(st *azState, t Tool) {
	key := strings.Join([]string{t.Agent, t.Kind, t.Name, t.Type, t.Endpoint, t.Auth}, "\x00")
	rows := &r.imp.Rows
	if i, ok := st.toolIdx[key]; ok {
		o := &rows.Tools[i]
		if t.Approval != ApprovalAsk {
			o.Approval = t.Approval
		}
		o.Unreadable = capList(dedupe(append(o.Unreadable, t.Unreadable...)), MaxUnreadable)
		return
	}
	rows.Tools = append(rows.Tools, t)
	st.toolIdx[key] = len(rows.Tools) - 1
}

func lastSegment(id string) string {
	return strings.ToLower(id[strings.LastIndexByte(id, '/')+1:])
}

func (r *reader) azAssignments(f *fileData, st *azState) error {
	for _, doc := range f.docs {
		items, err := r.azItems(f, doc, "principalId")
		if err != nil {
			return err
		}
		for _, it := range items {
			c := f.cur()
			principal, scope := c.str(it, "principalId"), c.str(it, "scope")
			f.element(principal != "" && scope != "")
			c.str(it, "principalType")
			roleName, roleID := c.str(it, "roleDefinitionName"), c.str(it, "roleDefinitionId")
			cond := false
			if v := f.get(it, "condition"); v != nil {
				if v.Kind == parse.String && !v.Cut {
					cond = v.Value != ""
				} else {
					c.flag("condition")
					cond = true
				}
			}
			if scope != "" {
				if err := r.azCheckScope(f, scope); err != nil {
					return err
				}
			}
			if principal == "" || scope == "" {
				r.skip(AzureRoleAssignments)
				st.badAssign++
				continue
			}
			key := strings.ToLower(principal)
			if !st.principals[key] {
				continue
			}
			r.azRoleGrants(st, f.idx, key, scope, roleName, roleID, cond, c.bad)
			if st.err != nil {
				return st.err
			}
		}
	}
	return nil
}

func isWild(s string) bool { return strings.ContainsAny(s, "*?") }

// azRoleGrants adds the grants of one assignment; the name and the ID may name different roles, and both are used.
func (r *reader) azRoleGrants(st *azState, file int, identity, scope, name, id string, cond bool, bad []string) {
	type role struct {
		name string
		def  *azRole
	}
	var roles []role
	if name != "" {
		roles = append(roles, role{name, st.roles[strings.ToLower(name)]})
	}
	if id != "" {
		if d := st.roleByID[lastSegment(id)]; d != nil && !slices.ContainsFunc(roles, func(x role) bool { return x.def == d }) {
			if d.name == "" || !slices.ContainsFunc(roles, func(x role) bool { return strings.EqualFold(x.name, d.name) }) {
				roles = append(roles, role{d.name, d})
			}
		}
	}
	if len(roles) == 0 {
		roles = append(roles, role{"", nil})
	}
	for _, rl := range roles {
		action, policy := rl.name, rl.name
		if action == "" {
			action, policy = "role-not-exported", lastSegment(id)
			if id == "" {
				policy = ""
			}
		}
		known := rl.name != "" && !isWild(rl.name) && r.opt.Catalog.CloudLookup("azure", rl.name).Known
		if !known && (rl.def == nil || rl.def.broken) {
			st.unresolved[identity] = true
			st.missing++
		}
		negated := rl.def != nil && rl.def.negated
		if once := "role\x00" + identity + "\x00" + scope + "\x00" + strings.ToLower(action) + fmt.Sprint(cond, negated); st.seen[once] {
			continue
		} else {
			st.seen[once] = true
		}
		if negated {
			st.negated[strings.ToLower(rl.name)] = true
		}
		g := Grant{Where: Where{File: file, Unreadable: bad}, Identity: identity, Action: action, Resource: scope, Conditional: cond || negated, Policy: policy}
		r.azRow(st, g)
		if known || rl.def == nil {
			continue
		}
		for _, a := range append(slices.Clone(rl.def.actions), rl.def.data...) {
			if st.err != nil {
				return
			}
			r.azRow(st, Grant{Where: Where{File: rl.def.file, Unreadable: rl.def.bad}, Identity: identity, Action: a, Resource: scope,
				Conditional: cond || negated || rl.def.broken, Policy: policy})
		}
	}
}

func (r *reader) azRow(st *azState, g Grant) {
	key := strings.Join([]string{g.Identity, g.Action, g.Resource, g.Policy, fmt.Sprint(g.Conditional)}, "\x00")
	if st.seen[key] {
		return
	}
	st.seen[key] = true
	if st.grants++; st.grants > MaxRows {
		if st.err == nil {
			st.err = &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("more than %d grants in the role assignments; the limit is %d rows", MaxRows, MaxRows)}
		}
		return
	}
	r.imp.Rows.Grants = append(r.imp.Rows.Grants, g)
}

func (r *reader) azFinish(st *azState) error {
	rows := &r.imp.Rows
	for i := range rows.Agents {
		a := &rows.Agents[i]
		for j := range a.Identities {
			id := &a.Identities[j]
			switch {
			case id.Resolved != "":
			case !st.assigns:
				id.Resolved = Unknown
			case st.unresolved[id.ID]:
				id.Resolved = No
			case st.badAssign > 0:
				id.Resolved = Unknown
			default:
				id.Resolved = Yes
			}
		}
		slices.SortFunc(a.Identities, func(x, y Identity) int {
			if c := strings.Compare(x.How, y.How); c != 0 {
				return c
			}
			return strings.Compare(x.ID, y.ID)
		})
		a.OwnerTags = azTags(a.OwnerTags)
	}
	slices.SortStableFunc(rows.Grants, func(x, y Grant) int {
		for _, c := range []int{strings.Compare(x.Identity, y.Identity), strings.Compare(x.Policy, y.Policy), strings.Compare(x.Action, y.Action),
			strings.Compare(x.Resource, y.Resource), x.File - y.File} {
			if c != 0 {
				return c
			}
		}
		return 0
	})
	seen := map[string]bool{}
	secrets := rows.Secrets[:0]
	for _, s := range rows.Secrets {
		if k := s.Agent + "\x00" + s.KeyName + "\x00" + s.Fingerprint; !seen[k] {
			seen[k] = true
			secrets = append(secrets, s)
		}
	}
	rows.Secrets = secrets
	idle := 0
	for _, p := range slices.Sorted(mapKeys(st.projects)) {
		switch {
		case !st.examined[p]:
			idle++
		case !st.noCover[p]:
			r.loc(p)
		}
	}
	if idle > 0 {
		r.notice(fmt.Sprintf("%d projects in azure-projects have no azure-agents element and were not examined", idle))
	}
	if n := len(st.noCover); n > 0 {
		r.notice(fmt.Sprintf("%d projects have an agent list or an agent that could not be read, so they are not counted as covered", n))
	}
	if st.badPages > 0 {
		r.notice(fmt.Sprintf("%d agent lists had no readable data list", st.badPages))
	}
	if st.overTools {
		r.notice("an agent with its own identity and tools also gets the project identity's permissions as a tool identity; this may be more than the agent can do")
	}
	r.notEvaluated("MS-084", "the values of the endpoint's authorization_schemes are not documented, so endpoint authentication is not known")
	if !st.assigns {
		r.notEvaluated("MS-083", "no azure-role-assignments file was given, so the roles of the identities are not known")
		r.notEvaluated("MS-085", "no azure-role-assignments file was given, so the roles of the identities are not known")
		r.notice("role assignments not examined: no azure-role-assignments file was given")
	} else {
		if st.badAssign > 0 {
			r.notice(fmt.Sprintf("%d role assignments had no readable principal or scope; no identity is proven to have only the roles listed", st.badAssign))
		}
		if st.missing > 0 {
			r.notice(fmt.Sprintf("%d role assignments name a role that no file defines; their abilities are unknown", st.missing))
		}
		if len(st.negated) > 0 {
			r.notice(fmt.Sprintf("%d roles have NotActions or NotDataActions, which are not evaluated; their grants are marked conditional", len(st.negated)))
		}
		if !st.defs {
			r.notice("custom roles are not examined: no azure-role-definitions file was given")
		}
	}
	var multi []string
	for _, f := range r.files {
		if len(f.docs) > 1 {
			multi = append(multi, string(f.file.Kind))
		}
	}
	if len(multi) > 0 {
		r.notice("a file cut off between whole outputs by a tool that leaves no marker cannot be detected (" + strings.Join(slices.Compact(multi), ", ") + ")")
	}
	return nil
}

// azTags removes repeated owner tags and keeps at most the 100 the format holds.
func azTags(tags []OwnerTag) []OwnerTag {
	var out []OwnerTag
	for _, t := range tags {
		if len(out) < 100 && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}
