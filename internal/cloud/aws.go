package cloud

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// awsArn is an ARN split into the parts the importer uses.
type awsArn struct{ partition, service, region, account, resource string }

func parseARN(s string) (awsArn, bool) {
	p := strings.SplitN(s, ":", 6)
	if len(p) != 6 || p[0] != "arn" || p[1] == "" || p[2] == "" || p[5] == "" {
		return awsArn{}, false
	}
	return awsArn{p[1], p[2], p[3], p[4], p[5]}, true
}

// lambdaBase drops the version or alias from a function ARN.
func lambdaBase(s string) string {
	p := strings.SplitN(s, ":", 8)
	if len(p) >= 7 && p[2] == "lambda" && p[5] == "function" {
		return strings.Join(p[:7], ":")
	}
	return s
}

// awsAccount checks the account of an ARN against the one the operator named.
// The account aws is allowed for the policies AWS manages.
func (r *reader) awsAccount(f *fileData, what, arn string, managedOK bool) error {
	a, ok := parseARN(arn)
	switch {
	case !ok:
		return refuse(f, CodeMalformed, "%s is not an ARN", what)
	case a.account == r.opt.Account, managedOK && a.account == "aws":
		return nil
	}
	return refuse(f, CodeAccount, "%s names another account", what)
}

type awsFunction struct {
	role string
	env  []pair
	file *fileData
}

type awsRole struct {
	arn      string
	where    Where
	grants   []Grant
	attached []attachedPolicy
	tags     []pair
	boundary bool
	seen     map[string]bool
}

type attachedPolicy struct{ name, arn string }

type awsPolicy struct {
	doc  node
	file *fileData
	name string
}

type awsGateway struct {
	idx  int
	url  string
	auth string
	name string
}

type awsState struct {
	agentByID  map[string]string // agent ID -> ARN
	agentIdx   map[string]int    // resource -> index in Rows.Agents
	functions  map[string]*awsFunction
	roles      map[string]*awsRole
	policies   map[string]*awsPolicy
	gateways   map[string]*awsGateway // gateway ARN
	rtEnv      map[string][]string    // runtime ARN -> its environment values (in memory only)
	envDone    map[string]bool
	toolIdx    map[string]int
	rolesGiven bool
	fnGiven    bool
	foreignRef int
	noAgent    int
	noFunction int
	grants     int
	err        error
}

func (r *reader) readAWS() error {
	st := &awsState{agentByID: map[string]string{}, agentIdx: map[string]int{}, functions: map[string]*awsFunction{},
		roles: map[string]*awsRole{}, policies: map[string]*awsPolicy{}, gateways: map[string]*awsGateway{},
		rtEnv: map[string][]string{}, envDone: map[string]bool{}, toolIdx: map[string]int{}}
	st.rolesGiven = len(r.by[AWSRoles]) > 0
	st.fnGiven = len(r.by[AWSLambdaFunctions]) > 0
	steps := []struct {
		kind Kind
		read func(*fileData, *awsState) error
	}{
		{AWSRoles, r.awsRoles}, {AWSLambdaFunctions, r.awsFunctions}, {AWSAgents, r.awsAgents}, {AWSRuntimes, r.awsRuntimes},
		{AWSGateways, r.awsGateways}, {AWSActionGroups, r.awsActionGroups}, {AWSAgentKBs, r.awsKnowledgeBases},
		{AWSAgentCollabs, r.awsCollaborators}, {AWSAgentAliases, r.awsAliases}, {AWSGatewayTargets, r.awsTargets},
		{AWSTags, r.awsTags}, {AWSEvents, r.awsEvents},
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
	r.awsLinkRuntimes(st)
	return r.awsFinish(st)
}

// requiredCheck refuses a file in which no element has the member the kind
// cannot do without.
func (f *fileData) requiredCheck(what string) error {
	if f.elems > 0 && f.withReq == 0 {
		return refuse(f, CodeMissingField, "no element of %s has its required members", what)
	}
	return nil
}

// element counts one element read from a file, and whether it had what the
// kind requires.
func (f *fileData) element(hasRequired bool) {
	f.rows++
	f.elems++
	if hasRequired {
		f.withReq++
	}
}

// putAgent adds an agent row, or joins it with the row that has its resource:
// identities and tags are the union, and the agent is disabled only if both
// say so.
func (r *reader) putAgent(st *awsState, a Agent) int {
	rows := &r.imp.Rows
	if i, ok := st.agentIdx[a.Resource]; ok {
		o := &rows.Agents[i]
		if o.State != a.State && (o.State != StateDisabled || a.State != StateDisabled) {
			o.State = StateEnabled
			if o.State == StateUnknown || a.State == StateUnknown {
				o.State = StateUnknown
			}
		}
		for _, id := range a.Identities {
			if !slices.ContainsFunc(o.Identities, func(x Identity) bool { return x.ID == id.ID && x.How == id.How }) {
				o.Identities = append(o.Identities, id)
			}
		}
		o.OwnerTags = append(o.OwnerTags, a.OwnerTags...)
		o.Images = dedupe(append(o.Images, a.Images...))
		o.EnvNames = dedupe(append(o.EnvNames, a.EnvNames...))
		o.Unreadable = dedupe(append(o.Unreadable, a.Unreadable...))
		return i
	}
	rows.Agents = append(rows.Agents, a)
	st.agentIdx[a.Resource] = len(rows.Agents) - 1
	r.loc(a.Location)
	return len(rows.Agents) - 1
}

// addTool adds a tool row once: the same tool seen in several versions keeps
// the looser approval.
func (r *reader) addTool(st *awsState, t Tool) {
	key := strings.Join([]string{t.Agent, t.Kind, t.Name, t.Type, t.Endpoint}, "\x00")
	rows := &r.imp.Rows
	if i, ok := st.toolIdx[key]; ok {
		o := &rows.Tools[i]
		if t.Approval != ApprovalAsk {
			o.Approval = t.Approval
		}
		if t.Enabled == Yes {
			o.Enabled = Yes
		}
		o.Unreadable = dedupe(append(o.Unreadable, t.Unreadable...))
		return
	}
	rows.Tools = append(rows.Tools, t)
	st.toolIdx[key] = len(rows.Tools) - 1
}

func (r *reader) addIdentity(st *awsState, agent, id, how string) {
	i, ok := st.agentIdx[agent]
	if !ok || id == "" {
		return
	}
	a := &r.imp.Rows.Agents[i]
	if !slices.ContainsFunc(a.Identities, func(x Identity) bool { return x.ID == id && x.How == how }) {
		a.Identities = append(a.Identities, Identity{ID: id, How: how})
	}
}

// awsFinish resolves the identities, writes the grants of every role and
// notes what the files could not say.
func (r *reader) awsFinish(st *awsState) error {
	rows := &r.imp.Rows
	for _, arn := range slices.Sorted(mapKeys(st.roles)) {
		rl := st.roles[arn]
		for _, ap := range rl.attached {
			r.awsAttached(st, rl, ap)
		}
	}
	if st.err != nil {
		return st.err
	}
	for i := range rows.Agents {
		a := &rows.Agents[i]
		for j := range a.Identities {
			id := &a.Identities[j]
			switch {
			case !st.rolesGiven:
				id.Resolved = Unknown
			case st.roles[id.ID] != nil:
				id.Resolved = Yes
			default:
				id.Resolved = No
			}
		}
		if role := st.roles[primaryRole(a)]; role != nil {
			a.OwnerTags = append(a.OwnerTags, ownerTags(role.tags, "role")...)
		}
	}
	for _, arn := range slices.Sorted(mapKeys(st.roles)) {
		rows.Grants = append(rows.Grants, st.roles[arn].grants...)
	}
	if st.foreignRef > 0 {
		r.notice(fmt.Sprintf("%d tools or collaborators point at an ARN of another account; they are kept, and their abilities are unknown", st.foreignRef))
	}
	if st.noAgent > 0 {
		r.notice(fmt.Sprintf("%d elements name an agent or gateway that no file of this set lists and were left out", st.noAgent))
	}
	if st.noFunction > 0 {
		r.notice(fmt.Sprintf("%d tools run a Lambda function that aws-lambda-functions does not list; their abilities are unknown", st.noFunction))
	}
	if !st.rolesGiven {
		r.notEvaluated("MS-083", "no aws-roles file was given, so the permissions of the roles are not known")
		r.notEvaluated("MS-085", "no aws-roles file was given, so the permissions of the roles are not known")
		r.notice("role permissions not examined: no aws-roles file was given")
	}
	if len(r.by[AWSGateways]) == 0 {
		r.notEvaluated("MS-084", "no aws-gateways file was given, so no gateway authorizer is known")
	}
	if len(r.by[AWSGatewayTargets]) == 0 {
		r.notEvaluated("MS-022", "no aws-gateway-targets file was given, so no MCP target is known")
		r.notEvaluated("MS-023", "no aws-gateway-targets file was given, so no MCP target is known")
	}
	if !st.fnGiven {
		r.notice("tools run by Lambda functions are not examined: no aws-lambda-functions file was given")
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

func primaryRole(a *Agent) string {
	for _, id := range a.Identities {
		if id.How == HowRole {
			return id.ID
		}
	}
	return ""
}

func awsStateOf(status string) string {
	switch status {
	case "DELETING", "DELETE_FAILED", "FAILED":
		return StateDisabled
	case "":
		return StateUnknown
	}
	return StateEnabled
}

// awsMarker reports whether a page says more pages follow.
func (c *cur) awsMarker(page node) bool {
	for _, k := range []string{"NextToken", "nextToken", "NextMarker"} {
		if c.str(page, k) != "" {
			return true
		}
	}
	if t, _ := c.boolean(page, "IsTruncated"); t && c.str(page, "Marker") != "" {
		return true
	}
	return false
}

// regionOf is the region in an ARN; "" when there is none.
func regionOf(arn string) string {
	if a, ok := parseARN(arn); ok {
		return a.region
	}
	return ""
}

func (r *reader) awsAgents(f *fileData, st *awsState) error {
	for _, doc := range f.docs {
		c := f.cur()
		if f.errorShape(doc) {
			return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		ag := c.obj(doc, "agent")
		id, arn := c.str(ag, "agentId"), c.str(ag, "agentArn")
		f.element(id != "" && arn != "")
		if id == "" || arn == "" {
			r.skip(AWSAgents)
			continue
		}
		if err := r.awsAccount(f, "an agent ARN", arn, false); err != nil {
			return err
		}
		a := Agent{Resource: arn, Type: TypeBedrockAgent, Name: c.str(ag, "agentName"), Location: regionOf(arn),
			State: awsStateOf(c.str(ag, "agentStatus"))}
		if a.Name == "" {
			a.Name = id
		}
		c.str(ag, "agentCollaboration")
		if role := c.str(ag, "agentResourceRoleArn"); role != "" {
			if _, ok := parseARN(role); !ok {
				c.flag("agentResourceRoleArn")
			} else if err := r.awsAccount(f, "a role ARN", role, false); err != nil {
				return err
			} else {
				a.Identities = []Identity{{ID: role, How: HowRole}}
			}
		}
		a.Where = c.where()
		st.agentByID[id] = arn
		r.putAgent(st, a)
	}
	return nil
}

func (r *reader) awsRuntimes(f *fileData, st *awsState) error {
	for _, doc := range f.docs {
		c := f.cur()
		if f.errorShape(doc) {
			return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		arn := c.str(doc, "agentRuntimeArn")
		f.element(arn != "")
		if arn == "" {
			r.skip(AWSRuntimes)
			continue
		}
		if err := r.awsAccount(f, "a runtime ARN", arn, false); err != nil {
			return err
		}
		c.str(doc, "agentRuntimeId")
		a := Agent{Resource: arn, Type: TypeAgentCoreRuntime, Name: c.str(doc, "agentRuntimeName"), Location: regionOf(arn),
			State: awsStateOf(c.str(doc, "status"))}
		if a.Name == "" {
			a.Name = arn
		}
		if role := c.str(doc, "roleArn"); role != "" {
			if _, ok := parseARN(role); !ok {
				c.flag("roleArn")
			} else if err := r.awsAccount(f, "a role ARN", role, false); err != nil {
				return err
			} else {
				a.Identities = []Identity{{ID: role, How: HowRole}}
			}
		}
		c.str(c.obj(doc, "networkConfiguration"), "networkMode")
		c.str(c.obj(doc, "protocolConfiguration"), "serverProtocol")
		art := c.obj(doc, "agentRuntimeArtifact")
		if uri := c.str(c.obj(art, "containerConfiguration"), "containerUri"); uri != "" {
			a.Images = []string{uri}
		}
		f.get(art, "codeConfiguration")
		vars := c.strMap(doc, "environmentVariables")
		a.EnvNames = r.envSecrets(f, arn, vars)
		for _, v := range vars {
			st.rtEnv[arn] = append(st.rtEnv[arn], v.v)
		}
		auth := AuthIAM
		if f.get(doc, "authorizerConfiguration") != nil {
			auth = AuthOAuth
		}
		r.imp.Rows.Endpoints = append(r.imp.Rows.Endpoints, Endpoint{Where: Where{File: f.idx}, Agent: arn, Authentication: auth, Exposure: "public"})
		a.Where = c.where()
		r.putAgent(st, a)
	}
	return nil
}

func (r *reader) awsGateways(f *fileData, st *awsState) error {
	for _, doc := range f.docs {
		c := f.cur()
		if f.errorShape(doc) {
			return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		arn, id := c.str(doc, "gatewayArn"), c.str(doc, "gatewayId")
		f.element(arn != "" && id != "")
		if arn == "" || id == "" {
			r.skip(AWSGateways)
			continue
		}
		if err := r.awsAccount(f, "a gateway ARN", arn, false); err != nil {
			return err
		}
		a := Agent{Resource: arn, Type: TypeAgentCoreGateway, Name: c.str(doc, "name"), Location: regionOf(arn),
			State: awsStateOf(c.str(doc, "status"))}
		if a.Name == "" {
			a.Name = id
		}
		if role := c.str(doc, "roleArn"); role != "" {
			if _, ok := parseARN(role); !ok {
				c.flag("roleArn")
			} else if err := r.awsAccount(f, "a role ARN", role, false); err != nil {
				return err
			} else {
				a.Identities = []Identity{{ID: role, How: HowRole}}
			}
		}
		url := c.str(doc, "gatewayUrl")
		c.str(doc, "protocolType")
		f.get(doc, "authorizerConfiguration")
		auth := AuthUnknown
		switch c.str(doc, "authorizerType") {
		case "NONE":
			auth = AuthNone
		case "AWS_IAM":
			auth = AuthIAM
		case "CUSTOM_JWT":
			auth = AuthOAuth
		}
		a.Where = c.where()
		idx := r.putAgent(st, a)
		st.gateways[arn] = &awsGateway{idx: idx, url: url, auth: auth, name: a.Name}
		r.imp.Rows.Endpoints = append(r.imp.Rows.Endpoints, Endpoint{Where: Where{File: f.idx}, Agent: arn, Authentication: auth, Exposure: "public"})
		if auth == AuthNone {
			r.addTool(st, Tool{Where: Where{File: f.idx}, Agent: arn, Kind: ToolMCP, Name: a.Name, Endpoint: url, Auth: AuthNone})
		}
	}
	return nil
}

// awsLinkRuntimes joins a runtime to a gateway when one of the runtime's
// environment values is the gateway's URL. The values are not stored.
func (r *reader) awsLinkRuntimes(st *awsState) {
	for rt, vals := range st.rtEnv {
		for _, g := range st.gateways {
			if g.url == "" || !slices.Contains(vals, g.url) {
				continue
			}
			r.addTool(st, Tool{Where: Where{File: r.imp.Rows.Agents[st.agentIdx[rt]].File}, Agent: rt, Kind: ToolMCP, Name: g.name, Endpoint: g.url, Auth: g.auth})
		}
	}
}

func (r *reader) awsFunctions(f *fileData, st *awsState) error {
	for _, page := range f.docs {
		c := f.cur()
		if f.errorShape(page) {
			return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		fns := c.list(page, "Functions")
		if page.Kind != parse.Map || f.get(page, "Functions") == nil {
			return refuse(f, CodeMissingField, "no Functions list")
		}
		key := ""
		for _, fn := range fns {
			c := f.cur()
			arn := c.str(fn, "FunctionArn")
			f.element(arn != "")
			if arn == "" {
				r.skip(AWSLambdaFunctions)
				continue
			}
			if key == "" {
				key = regionOf(arn)
			}
			if err := r.awsAccount(f, "a function ARN", arn, false); err != nil {
				return err
			}
			c.str(fn, "FunctionName")
			role := c.str(fn, "Role")
			if role != "" {
				if _, ok := parseARN(role); !ok {
					c.flag("Role")
					role = ""
				} else if err := r.awsAccount(f, "a role ARN", role, false); err != nil {
					return err
				}
			}
			st.functions[lambdaBase(arn)] = &awsFunction{role: role, env: c.strMap(c.obj(fn, "Environment"), "Variables"), file: f}
		}
		f.page(key, c.awsMarker(page))
	}
	return nil
}

func (r *reader) awsActionGroups(f *fileData, st *awsState) error {
	for _, doc := range f.docs {
		c := f.cur()
		if f.errorShape(doc) {
			return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		g := c.obj(doc, "agentActionGroup")
		aid, gid := c.str(g, "agentId"), c.str(g, "actionGroupId")
		f.element(aid != "" && gid != "")
		if aid == "" || gid == "" {
			r.skip(AWSActionGroups)
			continue
		}
		c.str(g, "agentVersion")
		agent, ok := st.agentByID[aid]
		if !ok {
			st.noAgent++
			continue
		}
		t := Tool{Agent: agent, Kind: ToolOther, Name: c.str(g, "actionGroupName"), Enabled: Yes, Approval: ApprovalNone}
		if t.Name == "" {
			t.Name = gid
		}
		if c.str(g, "actionGroupState") == "DISABLED" {
			t.Enabled = No
		}
		sig := c.str(g, "parentActionSignature")
		exec := c.obj(g, "actionGroupExecutor")
		lambda, custom := c.str(exec, "lambda"), c.str(exec, "customControl")
		fns := c.list(c.obj(g, "functionSchema"), "functions")
		confirm := len(fns) > 0
		for _, fn := range fns {
			c.str(fn, "name")
			if c.str(fn, "requireConfirmation") != "ENABLED" {
				confirm = false
			}
		}
		if confirm {
			t.Approval = ApprovalAsk
		}
		hasAPI := f.get(g, "apiSchema") != nil
		switch {
		case sig != "":
			t.Type = sig
			if strings.HasSuffix(sig, "CodeInterpreter") || strings.HasPrefix(sig, "ANTHROPIC.") {
				t.Kind = ToolCode
			}
		case lambda != "":
			t.Kind = ToolFunction
			r.awsLambdaTool(f, st, &t, lambda)
		case custom != "":
			t.Kind, t.Type = ToolFunction, "return-control"
		case hasAPI:
			t.Kind, t.Type = ToolOpenAPI, "openapi"
		default:
			t.Type = "unknown-executor"
		}
		t.Where = c.where()
		r.addTool(st, t)
	}
	return nil
}

// awsLambdaTool says what a Lambda executor can do: its role's grants, when the
// role is known. A function of another account, or one the export does not
// list, is a reference whose abilities are unknown.
func (r *reader) awsLambdaTool(f *fileData, st *awsState, t *Tool, arn string) {
	a, ok := parseARN(arn)
	switch {
	case !ok || a.account != r.opt.Account:
		st.foreignRef++
		t.Type = "function"
		return
	case !st.fnGiven:
		t.Type = "function"
		return
	}
	fn := st.functions[lambdaBase(arn)]
	if fn == nil || fn.role == "" {
		st.noFunction++
		t.Type = "function"
		return
	}
	t.Identity = fn.role
	r.addIdentity(st, t.Agent, fn.role, HowTool)
	if key := t.Agent + "\x00" + lambdaBase(arn); !st.envDone[key] {
		st.envDone[key] = true
		r.envSecrets(fn.file, t.Agent, fn.env)
	}
}

func (r *reader) awsKnowledgeBases(f *fileData, st *awsState) error {
	for _, doc := range f.docs {
		c := f.cur()
		of, resp, err := f.envelope(doc)
		if err != nil {
			return err
		}
		if f.errorShape(resp) {
			return refuse(f, CodeNotExport, "the response is a vendor error, not an export")
		}
		sums := c.list(resp, "agentKnowledgeBaseSummaries")
		if f.get(resp, "agentKnowledgeBaseSummaries") == nil {
			f.element(false)
			continue
		}
		f.page(of, c.awsMarker(resp))
		agent, ok := st.agentByID[of]
		for _, s := range sums {
			c := f.cur()
			id := c.str(s, "knowledgeBaseId")
			f.element(id != "")
			if !ok {
				st.noAgent++
				continue
			}
			if id == "" {
				r.skip(AWSAgentKBs)
				continue
			}
			t := Tool{Agent: agent, Kind: ToolKnowledge, Name: id, Type: "knowledge-base", Enabled: Yes, Approval: ApprovalNone}
			if c.str(s, "knowledgeBaseState") == "DISABLED" {
				t.Enabled = No
			}
			t.Where = c.where()
			r.addTool(st, t)
		}
	}
	return nil
}

func (r *reader) awsCollaborators(f *fileData, st *awsState) error {
	for _, doc := range f.docs {
		c := f.cur()
		if f.errorShape(doc) {
			return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		sums := c.list(doc, "agentCollaboratorSummaries")
		if f.get(doc, "agentCollaboratorSummaries") == nil {
			f.element(false)
			continue
		}
		f.page("", c.awsMarker(doc))
		for _, s := range sums {
			c := f.cur()
			aid, name := c.str(s, "agentId"), c.str(s, "collaboratorName")
			f.element(aid != "")
			agent, ok := st.agentByID[aid]
			if !ok {
				st.noAgent++
				continue
			}
			arn := c.str(c.obj(s, "agentDescriptor"), "aliasArn")
			t := Tool{Agent: agent, Kind: ToolAgent, Name: name, Endpoint: arn, Enabled: Yes, Approval: ApprovalNone}
			if t.Name == "" {
				t.Name = arn
			}
			if a, ok := parseARN(arn); !ok || a.account != r.opt.Account {
				st.foreignRef++
				t.Type = "foreign-agent"
			}
			t.Where = c.where()
			r.addTool(st, t)
		}
	}
	return nil
}

func (r *reader) awsAliases(f *fileData, st *awsState) error {
	for _, doc := range f.docs {
		c := f.cur()
		of, resp, err := f.envelope(doc)
		if err != nil {
			return err
		}
		if f.errorShape(resp) {
			return refuse(f, CodeNotExport, "the response is a vendor error, not an export")
		}
		if f.get(resp, "agentAliasSummaries") == nil {
			f.element(false)
			continue
		}
		f.page(of, c.awsMarker(resp))
		for _, s := range c.list(resp, "agentAliasSummaries") {
			f.element(true)
			for _, rc := range c.list(s, "routingConfiguration") {
				c.str(rc, "agentVersion")
			}
		}
	}
	return nil
}

func (r *reader) awsTargets(f *fileData, st *awsState) error {
	for _, doc := range f.docs {
		c := f.cur()
		if f.errorShape(doc) {
			return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		garn, tid := c.str(doc, "gatewayArn"), c.str(doc, "targetId")
		f.element(garn != "" && tid != "")
		if garn == "" || tid == "" {
			r.skip(AWSGatewayTargets)
			continue
		}
		if err := r.awsAccount(f, "a gateway ARN", garn, false); err != nil {
			return err
		}
		if st.gateways[garn] == nil {
			st.noAgent++
			continue
		}
		t := Tool{Agent: garn, Kind: ToolOther, Name: c.str(doc, "name"), Enabled: Yes, Approval: ApprovalNone, Auth: AuthNone}
		if t.Name == "" {
			t.Name = tid
		}
		auth := ""
		for _, cp := range c.list(doc, "credentialProviderConfigurations") {
			switch c.str(cp, "credentialProviderType") {
			case "GATEWAY_IAM_ROLE":
				auth = AuthIAM
			case "OAUTH":
				auth = AuthOAuth
			case "API_KEY":
				auth = AuthKey
			default:
				auth = AuthUnknown
			}
			f.get(cp, "credentialProvider")
		}
		if auth != "" {
			t.Auth = auth
		}
		mcp := c.obj(c.obj(doc, "targetConfiguration"), "mcp")
		switch {
		case f.get(mcp, "mcpServer") != nil:
			t.Kind = ToolMCP
			t.Endpoint = c.str(c.obj(mcp, "mcpServer"), "endpoint")
		case f.get(mcp, "lambda") != nil:
			t.Kind = ToolFunction
			arn := c.str(c.obj(mcp, "lambda"), "lambdaArn")
			t.Auth = AuthIAM
			r.awsLambdaTool(f, st, &t, arn)
		case f.get(mcp, "openApiSchema") != nil:
			t.Kind, t.Type = ToolOpenAPI, "openapi"
		case f.get(mcp, "smithyModel") != nil:
			t.Type = "smithy"
		default:
			t.Type = "unknown-target"
		}
		t.Where = c.where()
		r.addTool(st, t)
	}
	return nil
}

func (r *reader) awsTags(f *fileData, st *awsState) error {
	for _, doc := range f.docs {
		c := f.cur()
		of, resp, err := f.envelope(doc)
		if err != nil {
			return err
		}
		if f.errorShape(resp) {
			return refuse(f, CodeNotExport, "the response is a vendor error, not an export")
		}
		if err := r.awsAccount(f, "a tagged ARN", of, false); err != nil {
			return err
		}
		tagsNode := f.get(resp, "tags")
		f.element(tagsNode != nil)
		tags := c.strMap(resp, "tags")
		f.page(of, c.awsMarker(resp))
		i, ok := st.agentIdx[of]
		if !ok {
			continue
		}
		a := &r.imp.Rows.Agents[i]
		a.OwnerTags = append(a.OwnerTags, ownerTags(tags, "resource")...)
		if repo := repoTag(tags); repo != "" && a.Repo == "" {
			a.Repo = repo
		}
		a.Unreadable = dedupe(append(a.Unreadable, c.bad...))
	}
	return nil
}

var awsCreateEvents = []string{"CreateAgent", "CreateAgentRuntime", "CreateGateway"}

func (r *reader) awsEvents(f *fileData, st *awsState) error {
	for _, page := range f.docs {
		c := f.cur()
		if f.errorShape(page) {
			return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		evs := c.list(page, "Events")
		if f.get(page, "Events") == nil {
			f.element(false)
			continue
		}
		f.page("", c.awsMarker(page))
		for _, ev := range evs {
			c := f.cur()
			name := c.str(ev, "EventName")
			f.element(name != "")
			when := c.str(ev, "EventTime")
			c.str(ev, "Username")
			for _, res := range c.list(ev, "Resources") {
				c.str(res, "ResourceType")
				c.str(res, "ResourceName")
			}
			raw := c.str(ev, "CloudTrailEvent")
			if !slices.Contains(awsCreateEvents, name) || raw == "" {
				continue
			}
			ct := f.embedded(raw)
			if ct == nil {
				continue
			}
			resp := f.get(ct, "responseElements")
			resource := ""
			for _, p := range [][]string{{"agent", "agentArn"}, {"agentRuntimeArn"}, {"gatewayArn"}} {
				if n := f.path(resp, p...); n != nil && n.Kind == parse.String && !n.Cut {
					resource = n.Value
				}
			}
			user := awsCreator(f, f.get(ct, "userIdentity"))
			if resource == "" || user == "" {
				continue
			}
			r.imp.Rows.Creators = append(r.imp.Rows.Creators, Creator{Where: Where{File: f.idx}, Resource: resource, User: user, Time: when})
		}
	}
	return nil
}

// awsCreator names the person in a CloudTrail user identity: the user name of
// an IAM user, or a session name that is an e-mail address.
func awsCreator(f *fileData, id node) string {
	str := func(n node) string {
		if n != nil && n.Kind == parse.String && !n.Cut {
			return n.Value
		}
		return ""
	}
	switch str(f.get(id, "type")) {
	case "IAMUser":
		return str(f.get(id, "userName"))
	case "AssumedRole", "FederatedUser":
		arn := str(f.get(id, "arn"))
		if i := strings.LastIndexByte(arn, '/'); i >= 0 && strings.Contains(arn[i+1:], "@") {
			return arn[i+1:]
		}
	}
	return ""
}
