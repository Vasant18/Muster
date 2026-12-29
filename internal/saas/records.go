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

// Tool is the agent's tool name for a vendor.
func Tool(vendor string) string {
	if vendor == Google {
		return "google-workspace"
	}
	return "entra"
}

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
	switch imp.Vendor {
	case Microsoft:
		m.entra()
	case Google:
		m.google()
	}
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
	r := m.imp.Rows
	var parts []string
	add := func(n int, at func(i int) (Where, any)) {
		for i := 0; i < n; i++ {
			if w, v := at(i); w.File == file {
				b, _ := json.Marshal(v)
				parts = append(parts, lineMember.ReplaceAllString(string(b), ""))
			}
		}
	}
	add(len(r.Grants), func(i int) (Where, any) { return r.Grants[i].Where, r.Grants[i] })
	add(len(r.Apps), func(i int) (Where, any) { return r.Apps[i].Where, r.Apps[i] })
	add(len(r.AppRoleAssignments), func(i int) (Where, any) { return r.AppRoleAssignments[i].Where, r.AppRoleAssignments[i] })
	add(len(r.OwnerLinks), func(i int) (Where, any) { return r.OwnerLinks[i].Where, r.OwnerLinks[i] })
	add(len(r.AgentIdentities), func(i int) (Where, any) { return r.AgentIdentities[i].Where, r.AgentIdentities[i] })
	add(len(r.Users), func(i int) (Where, any) { return r.Users[i].Where, r.Users[i] })
	add(len(r.GoogleApps), func(i int) (Where, any) { return r.GoogleApps[i].Where, r.GoogleApps[i] })
	add(len(r.Tokens), func(i int) (Where, any) { return r.Tokens[i].Where, r.Tokens[i] })
	slices.Sort(parts)
	return digest([]byte(string(m.imp.Files[file].Kind) + "\x00" + strings.Join(parts, "\n")))
}

var lineMember = regexp.MustCompile(`"line":[0-9]+,?`)

func (m *mapper) unreadableIn(file int) bool {
	r := m.imp.Rows
	for _, g := range r.Grants {
		if g.File == file && len(g.Unreadable) > 0 {
			return true
		}
	}
	for _, a := range r.Apps {
		if a.File == file && len(a.Unreadable) > 0 {
			return true
		}
	}
	for _, a := range r.GoogleApps {
		if a.File == file && len(a.Unreadable) > 0 {
			return true
		}
	}
	for _, t := range r.Tokens {
		if t.File == file && len(t.Unreadable) > 0 {
			return true
		}
	}
	return false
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
func (m *mapper) judge(tool string, ids []string) {
	counted := 0
	for _, id := range ids {
		a := m.apps[id]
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
			counted++
			continue
		}
		m.agents = append(m.agents, j)
	}
	if counted > 0 {
		m.info = append(m.info, fmt.Sprintf("%d apps are not agents: no agent name and no broad permission", counted))
	}
}

func (m *mapper) emit() {
	slices.SortFunc(m.agents, func(a, b *judged) int { return cmp.Compare(a.id, b.id) })
	tool := Tool(m.imp.Vendor)
	m.owners = map[model.ID]*model.Owner{}
	for _, j := range m.agents {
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
		reach := "users"
		var perms []*model.Permission
		have := map[model.ID]bool{}
		slices.SortFunc(j.perms, func(x, y perm) int {
			return cmp.Or(cmp.Compare(x.how, y.how), cmp.Compare(x.resource, y.resource), cmp.Compare(x.name, y.name),
				cmp.Compare(x.scope, y.scope), cmp.Compare(x.file, y.file), cmp.Compare(x.line, y.line))
		})
		for _, p := range j.perms {
			if p.reach == "tenant" {
				reach = "tenant"
			}
			rule := "saas:" + p.how + ":" + p.resource + ":" + p.name
			pr := &model.Permission{Context: cid, Scope: p.scope, Decision: model.DecisionAllow, Rule: model.T(rule)}
			pr.Common = model.Common{ID: model.PermissionID(m.tenant, cid, string(p.scope), model.DecisionAllow, rule),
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
		if _, isApp := m.apps[strings.ToLower(id)]; isApp && !m.isUser(id) {
			return cand{key: id, state: "disabled"} // another application is not an accountable person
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
		case m.dir.complete:
			return cand{key: id, state: "departed"}
		}
		return cand{key: id, state: "unchecked"}
	}
	seen := map[string]bool{}
	for _, role := range []string{"sponsor", "owner"} {
		if len(cands) > 0 {
			break
		}
		for _, o := range j.owners {
			if o.role == role && !seen[strings.ToLower(o.id)] {
				seen[strings.ToLower(o.id)] = true
				cands = append(cands, classify(o.id))
			}
		}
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
