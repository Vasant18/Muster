package saas

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// Result is what an import gives the census: records, notes about rows that
// could not be read, and plain statements for the operator.
type Result struct {
	Records []model.Record
	Notes   []model.Note
	Info    []string
}

// Tool is the tool name of a vendor's agents. Copilot Studio agents come in a
// Microsoft import and carry their own.
func Tool(vendor string) string {
	switch vendor {
	case Google:
		return "google-workspace"
	case Slack:
		return Slack
	case GitHub:
		return "github-app"
	case Okta:
		return Okta
	}
	return "entra"
}

const toolCopilot = "copilot-studio"

// AgentKey is the stable part of an agent's ID: the account and the vendor's
// ID of the app, lower case.
func AgentKey(account, appID string) string { return account + ":" + strings.ToLower(appID) }

// perm is one permission an app holds.
type perm struct {
	how       string // application or delegated
	resource  string
	name      string
	scope     model.Scope
	principal string // the consenting user, for a user's grant
	reach     string // tenant or users
	file      int
	line      int
	inherited bool
	ask       bool // the user is asked before each use
}

// app is one candidate agent before it is judged.
type app struct {
	id       string
	name     string
	enabled  Tristate
	perms    []perm
	identity bool
	notInExp bool // a grant names it but the app list does not
	publish  string
	file     int
	line     int
	granters map[string]bool
	// owners and sponsors are principal IDs.
	owners []ownerRef
	users  map[string]bool // Google: users with a token

	tool         string
	reach        string // tenant when the account shares the app, whatever its permissions say
	approvedOnly bool   // Slack: in the approved list and in no installed list
	linked       string // the Entra agent a Copilot Studio agent is the same as
	quarantined  bool
	ownerNote    string
}

type ownerRef struct {
	id   string
	role string
}

// directory is the users the import knows and whether it is complete.
type directory struct {
	given    bool
	complete bool
	byKey    map[string]User
}

func (d directory) lookup(key string) (User, bool) {
	u, ok := d.byKey[strings.ToLower(key)]
	return u, ok
}

// Records turns an import into records. The result does not depend on the
// order of files or of rows.
func Records(imp *Import, cat *catalog.Catalog) Result {
	m := &mapper{imp: imp, cat: cat, tenant: imp.Tenant}
	m.sources()
	m.apps = map[string]*app{}
	switch imp.Vendor {
	case Microsoft:
		m.entra()
		m.copilot()
	case Google:
		m.google()
	case Slack:
		m.slack()
	case GitHub:
		m.github()
	case Okta:
		m.okta()
	}
	m.judge(m.ids())
	m.emit()
	return Result{Records: m.recs, Notes: m.notes, Info: m.info}
}

type mapper struct {
	imp    *Import
	cat    *catalog.Catalog
	tenant string

	srcIDs  []model.ID
	srcPath []string
	dir     directory
	apps    map[string]*app
	agents  []*judged
	recs    []model.Record
	notes   []model.Note
	info    []string
	owners  map[model.ID]*model.Owner

	logins                          map[string]string // a principal's sign-in name, when the export gives one
	groups                          map[string]bool   // principals that are groups: shown as owners, never accountable
	byLogin                         bool              // an owner reference is itself a sign-in name (GitHub actors)
	capShort, capListed, capCounted int
}

type judged struct {
	*app
	conf   model.Confidence
	why    string
	broad  []string
	reach  string
	ownerS string
	owner  model.ID
	detail string
	grants int
}

func (m *mapper) sources() {
	kinds := map[Kind]int{}
	for _, in := range m.imp.Files {
		kinds[in.Kind]++
	}
	seen := map[Kind]int{}
	for i, in := range m.imp.Files {
		path := m.imp.Vendor + ":" + m.imp.Account + "/" + string(in.Kind)
		if kinds[in.Kind] > 1 {
			seen[in.Kind]++
			path += "#" + strconv.Itoa(seen[in.Kind])
		}
		sum := m.rowsDigest(i)
		id := model.SourceID(m.tenant, sum)
		m.srcIDs = append(m.srcIDs, id)
		m.srcPath = append(m.srcPath, path)
		parse := model.ParseOK
		if m.unreadableIn(i) {
			parse = model.ParseNotes
		}
		s := &model.Source{Path: model.T(path), SHA256: sum, Size: int64(in.Size), Collector: "import-saas", CollectorVersion: "1",
			Format: "saas-export", Parse: parse}
		s.Common = model.Common{ID: id, Kind: model.KindSource, Tenant: m.tenant, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: id, Path: model.T(path)}}}
		m.recs = append(m.recs, s)
	}
}

// rowsDigest names a file by the normalised rows read from it, so the same
// rows give the same source whatever the file looked like.
func (m *mapper) rowsDigest(file int) string {
	var parts []string
	m.imp.Rows.each(func(w Where, v any) {
		if w.File == file {
			b, _ := json.Marshal(v)
			parts = append(parts, lineMember.ReplaceAllString(string(b), ""))
		}
	})
	slices.Sort(parts)
	return digest([]byte(string(m.imp.Files[file].Kind) + "\x00" + strings.Join(parts, "\n")))
}

var lineMember = regexp.MustCompile(`"line":[0-9]+,?`)

func (m *mapper) unreadableIn(file int) bool {
	found := false
	m.imp.Rows.each(func(w Where, _ any) { found = found || w.File == file && len(w.Unreadable) > 0 })
	return found
}

func (m *mapper) note(w Where, what string) {
	for _, field := range w.Unreadable {
		m.notes = append(m.notes, model.Note{Rule: "MS-901", Reason: "shape", Source: m.srcIDs[w.File], Path: model.T(m.srcPath[w.File]),
			Line: w.Line, Pointer: model.T(field), Message: model.T("expected a readable " + what + " value")})
	}
}

// directory builds the users lookup. The importer calls it once.
func (m *mapper) users(kinds ...Kind) {
	m.dir = directory{byKey: map[string]User{}}
	var files []int
	for i, in := range m.imp.Files {
		if slices.Contains(kinds, in.Kind) {
			files = append(files, i)
			m.dir.given = true
		}
	}
	m.dir.complete = m.dir.given
	for _, i := range files {
		if m.imp.Files[i].Partial {
			m.dir.complete = false
		}
	}
	for _, u := range m.imp.Rows.Users {
		for _, key := range []string{u.ID, u.Login, u.Mail} {
			if key == "" {
				continue
			}
			k := strings.ToLower(key)
			if old, ok := m.dir.byKey[k]; ok {
				u = mergeUser(old, u)
			}
			m.dir.byKey[k] = u
		}
	}
}

// mergeUser keeps the riskier reading of two rows for one user: a person is
// active when either row says so.
func mergeUser(a, b User) User {
	rank := map[string]int{"active": 3, "unknown": 2, "disabled": 1, "departed": 0}
	if rank[b.State] > rank[a.State] {
		a.State = b.State
	}
	if a.Login == "" {
		a.Login = b.Login
	}
	if a.Mail == "" {
		a.Mail = b.Mail
	}
	return a
}

func sharedAccount(login string) bool {
	local, _, _ := strings.Cut(strings.ToLower(login), "@")
	if strings.HasSuffix(local, "[bot]") {
		return true
	}
	switch local {
	case "admin", "administrator", "root", "noreply", "no-reply", "donotreply", "do-not-reply":
		return true
	}
	return strings.HasPrefix(local, "svc")
}

// mergeEnabled gives the state of an app that appears in several rows:
// disabled only when every row says so.
func mergeEnabled(a, b Tristate) Tristate {
	switch {
	case a == "":
		return b
	case a == Yes || b == Yes:
		return Yes
	case a == Unknown || b == Unknown:
		return Unknown
	}
	return No
}

func (m *mapper) evidence(file, line int) []model.Evidence {
	return []model.Evidence{{Source: m.srcIDs[file], Path: model.T(m.srcPath[file]), Line: line}}
}

// judge decides which candidates are agents and why.
func (m *mapper) judge(ids []string) {
	counted := map[string]int{}
	for _, id := range ids {
		a := m.apps[id]
		tool := a.tool
		j := &judged{app: a}
		for _, p := range a.perms {
			g := m.cat.SaaSLookup(m.imp.Vendor, p.resource, p.name, p.how)
			if g.Broad {
				j.broad = append(j.broad, p.name)
			}
		}
		slices.Sort(j.broad)
		j.broad = slices.Compact(j.broad)
		switch word, hit := m.cat.SaaSAgentWord(tool, a.name); {
		case a.identity:
			j.conf, j.why = model.Observed, "vendor"
		case hit:
			j.conf, j.why = model.Inferred, "name:"+word
		case len(j.broad) > 0:
			j.conf, j.why = model.Presumed, "broad"
		case a.notInExp:
			j.conf, j.why = model.Presumed, "unlisted"
		default:
			counted[tool]++
			continue
		}
		if a.approvedOnly && j.conf != model.Observed {
			j.conf = model.Presumed // approved is not installed
		}
		m.agents = append(m.agents, j)
	}
	for _, tool := range sortedTools(counted) {
		m.info = append(m.info, fmt.Sprintf("%d apps are not agents: no agent name and no broad permission", counted[tool]))
	}
}

func sortedTools(m map[string]int) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (m *mapper) emit() {
	slices.SortFunc(m.agents, func(a, b *judged) int { return cmp.Or(cmp.Compare(a.tool, b.tool), cmp.Compare(a.id, b.id)) })
	m.owners = map[model.ID]*model.Owner{}
	for _, j := range m.agents {
		tool := j.tool
		aid := model.AgentID(m.tenant, "", tool, "", AgentKey(m.imp.Account, j.id))
		cid := model.ContextID(m.tenant, aid, "")
		name := j.name
		if name == "" {
			name = "(unnamed app " + j.id + ")"
		}
		ev := m.evidence(j.file, j.line)
		a := &model.Agent{Name: model.T(name), AgentKind: model.SaaSAgent, Tool: tool, Contexts: []model.ID{cid},
			Modes: map[string]model.Text{}}
		a.Common = model.Common{ID: aid, Kind: model.KindAgent, Tenant: m.tenant, Confidence: j.conf, Evidence: ev}
		state := "unknown"
		switch j.enabled {
		case Yes:
			state = "enabled"
		case No:
			state = "disabled"
		}
		reach := cmp.Or(j.app.reach, "users")
		var perms []*model.Permission
		have := map[model.ID]bool{}
		slices.SortFunc(j.perms, func(x, y perm) int {
			return cmp.Or(cmp.Compare(x.how, y.how), cmp.Compare(x.resource, y.resource), cmp.Compare(x.name, y.name),
				cmp.Compare(x.scope, y.scope), cmp.Compare(b2i(x.ask), b2i(y.ask)), cmp.Compare(x.file, y.file), cmp.Compare(x.line, y.line))
		})
		for _, p := range j.perms {
			if p.reach == "tenant" {
				reach = "tenant"
			}
			rule := "saas:" + p.how + ":" + p.resource + ":" + p.name
			decision := model.DecisionAllow
			if p.ask {
				decision = model.DecisionAsk
			}
			pr := &model.Permission{Context: cid, Scope: p.scope, Decision: decision, Rule: model.T(rule)}
			pr.Common = model.Common{ID: model.PermissionID(m.tenant, cid, string(p.scope), decision, rule),
				Kind: model.KindPermission, Tenant: m.tenant, Confidence: model.Declared, Evidence: m.evidence(p.file, p.line)}
			if have[pr.ID] {
				continue
			}
			have[pr.ID] = true
			perms = append(perms, pr)
		}
		a.Modes[model.ModeSaaSAppID] = model.T(j.id)
		a.Modes[model.ModeSaaSState] = model.T(state)
		a.Modes[model.ModeSaaSReach] = model.T(reach)
		a.Modes[model.ModeSaaSWhy] = model.T(j.why)
		if len(j.broad) > 0 {
			a.Modes[model.ModeSaaSBroad] = model.T(strings.Join(j.broad, "\n"))
		}
		if j.publish != "" {
			a.Modes[model.ModeSaaSPublisher] = model.T(j.publish)
		}
		if len(j.granters) > 0 {
			a.Modes[model.ModeSaaSGranting] = model.T(strconv.Itoa(len(j.granters)))
		}
		if slices.ContainsFunc(j.perms, func(p perm) bool { return p.inherited }) {
			a.Modes[model.ModeSaaSInherited] = model.T("true")
		}
		if j.linked != "" {
			a.Modes[model.ModeSaaSLinked] = model.T(j.linked)
		}
		if j.quarantined {
			a.Modes[model.ModeSaaSQuarantined] = model.T("true")
		}
		m.owner(a, j)
		ctx := &model.Context{Agent: aid}
		ctx.Common = model.Common{ID: cid, Kind: model.KindContext, Tenant: m.tenant, Confidence: model.Declared, Evidence: ev}
		m.recs = append(m.recs, a, ctx)
		for _, p := range perms {
			m.recs = append(m.recs, p)
		}
	}
	for _, id := range sortedOwnerIDs(m.owners) {
		m.recs = append(m.recs, m.owners[id])
	}
}

func sortedOwnerIDs(o map[model.ID]*model.Owner) []model.ID {
	var ids []model.ID
	for id := range o {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// owner decides the agent's owner and records how.
func (m *mapper) owner(a *model.Agent, j *judged) {
	type cand struct {
		key, login string
		state      string // active, unchecked, disabled, departed
	}
	var cands []cand
	classify := func(id string) cand {
		low := strings.ToLower(id)
		if _, isApp := m.apps[low]; isApp && !m.isUser(id) || m.groups[low] {
			return cand{key: id, state: "disabled"} // another application or a group is not an accountable person
		}
		u, ok := m.dir.lookup(id)
		switch {
		case ok:
			login := cmp.Or(u.Login, u.Mail)
			state := u.State
			switch {
			case sharedAccount(login), sharedAccount(u.Mail):
				state = "disabled"
			case state == "unknown":
				state = "active"
			}
			return cand{key: id, login: login, state: state}
		}
		login := m.logins[low]
		if m.byLogin {
			login = id
		}
		switch {
		case sharedAccount(login):
			return cand{key: id, login: login, state: "disabled"}
		case m.dir.complete:
			return cand{key: id, login: login, state: "departed"}
		}
		return cand{key: id, login: login, state: "unchecked"}
	}
	// A source whose people are none of them accountable does not answer: the
	// next one is read, and the people it named stay in the count.
	seen := map[string]bool{}
	for _, role := range []string{"sponsor", "owner", "maker"} {
		var tier []cand
		for _, o := range j.owners {
			if o.role == role && !seen[strings.ToLower(o.id)] {
				seen[strings.ToLower(o.id)] = true
				tier = append(tier, classify(o.id))
			}
		}
		if slices.ContainsFunc(tier, func(c cand) bool { return c.state == "active" || c.state == "unchecked" }) {
			cands = tier
			break
		}
		cands = append(cands, tier...)
	}
	detail := ""
	viaConsent := false
	if len(cands) == 0 {
		var ids []string
		for g := range j.granters {
			ids = append(ids, g)
		}
		slices.Sort(ids)
		var live []cand
		for _, id := range ids {
			if c := classify(id); c.state == "active" || c.state == "unchecked" {
				live = append(live, c)
			}
		}
		if len(live) == 1 {
			cands, viaConsent = live, true
		}
		if len(ids) > 1 || (len(ids) == 1 && len(live) == 0) {
			detail = fmt.Sprintf("%d users granted access", len(ids))
		}
	}
	state := "none"
	var chosen *cand
	slices.SortFunc(cands, func(x, y cand) int { return cmp.Or(cmp.Compare(x.login, y.login), cmp.Compare(x.key, y.key)) })
	for _, want := range []string{"active", "unchecked"} {
		for i := range cands {
			if cands[i].state == want && chosen == nil {
				chosen, state = &cands[i], want
			}
		}
	}
	if chosen == nil && len(cands) > 0 {
		state = "departed"
		for _, c := range cands {
			if c.state == "disabled" {
				state = "disabled"
			}
		}
		detail = fmt.Sprintf("%d declared owners, none accountable", len(cands))
	}
	if j.ownerNote != "" && chosen == nil {
		detail = strings.TrimSpace(detail + " " + j.ownerNote)
	}
	a.Modes[model.ModeSaaSOwnerState] = model.T(state)
	if detail != "" {
		a.Modes[model.ModeSaaSOwnerDetail] = model.T(detail)
	}
	if chosen == nil {
		return
	}
	principal := strings.ToLower(chosen.login)
	locator := principal
	if principal == "" {
		locator = "account:" + m.imp.Vendor + ":" + strings.ToLower(chosen.key)
	}
	o := &model.Owner{Principal: model.T(principal)}
	o.Common = model.Common{ID: model.OwnerID(m.tenant, locator), Kind: model.KindOwner, Tenant: m.tenant, Confidence: model.Observed,
		Evidence: a.Evidence}
	if old, ok := m.owners[o.ID]; !ok || old.Principal.Raw() == "" {
		m.owners[o.ID] = o
	}
	a.Owner, a.OwnerSource = o.ID, model.OwnerSaaSDeclared
	if viaConsent {
		a.OwnerSource = model.OwnerConsent
	}
}

func (m *mapper) isUser(id string) bool {
	_, ok := m.dir.lookup(id)
	return ok
}
