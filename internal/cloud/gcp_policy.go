package cloud

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// gcpQueryRoles are the roles that let a caller query an agent.
var gcpQueryRoles = []string{"roles/aiplatform.user", "roles/aiplatform.admin", "roles/aiplatform.viewer",
	"roles/owner", "roles/editor", "roles/viewer"}

type gcpBinding struct {
	role    string
	members []string
	cond    bool
	file    int
	bad     []string
}

type gcpRole struct {
	perms      []string
	have       map[string]bool
	deleted    bool
	unreadable bool
}

func (r *reader) gcpPolicy(f *fileData, st *gcpState) error {
	for _, doc := range f.docs {
		var items []node
		switch {
		case doc != nil && doc.Kind == parse.List:
			items = f.items(doc)
		default:
			items = []node{doc}
		}
		for _, p := range items {
			if p == nil || p.Kind != parse.Map {
				return refuse(f, CodeMalformed, "a policy is %s, not an object", kindOf(p))
			}
			if f.errorShape(p) {
				return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
			}
			f.get(p, "etag")
			f.get(p, "version")
			bs := f.get(p, "bindings")
			switch {
			case bs == nil:
				f.element(false)
				continue
			case bs.Kind != parse.List:
				return refuse(f, CodeMalformed, "bindings is %s, not a list", kindOf(bs))
			}
			for _, b := range f.items(bs) {
				c := f.cur()
				role := c.str(b, "role")
				members := c.strs(b, "members")
				hasMembers := f.get(b, "members") != nil
				cond := false
				if cn := f.get(b, "condition"); cn != nil {
					cond = true
					for _, k := range []string{"title", "description", "expression"} {
						f.get(cn, k)
					}
				}
				f.element(role != "" && hasMembers)
				if err := st.checkName(f, "a policy role", role); err != nil {
					return err
				}
				if b.Kind != parse.Map {
					c.flag("bindings")
					c.flag("members")
				}
				st.bindings = append(st.bindings, gcpBinding{role: role, members: members, cond: cond, file: f.idx, bad: c.bad})
				if len(st.bindings) > MaxRows*10 {
					return refuse(f, CodeTooLarge, "more than %d bindings; the limit is %d", MaxRows*10, MaxRows*10)
				}
			}
		}
	}
	return nil
}

func (r *reader) gcpRoles(f *fileData, st *gcpState) error {
	for _, doc := range f.docs {
		items, wrap, err := f.roots(doc, "roles")
		if err != nil {
			return err
		}
		if wrap != nil {
			f.page("", f.cur().gcpMarker(wrap))
		}
		for _, ro := range items {
			c := f.cur()
			name := c.str(ro, "name")
			has := f.get(ro, "includedPermissions") != nil
			perms := c.strs(ro, "includedPermissions")
			c.str(ro, "title")
			c.str(ro, "stage")
			deleted, _ := c.boolean(ro, "deleted")
			f.element(name != "" && has)
			if name == "" {
				r.skip(GCPRoles)
				continue
			}
			if err := st.checkName(f, "a role name", name); err != nil {
				return err
			}
			d := st.roles[name]
			if d == nil {
				d = &gcpRole{have: map[string]bool{}}
				st.roles[name] = d
			}
			d.perms = addNames(d.have, d.perms, perms)
			d.deleted = d.deleted || deleted
			d.unreadable = d.unreadable || len(c.bad) > 0 || !has
		}
	}
	return nil
}

// containsToken reports whether tok is in s with no name character on either side.
func containsToken(s, tok string, part func(byte) bool) bool {
	for from := 0; ; {
		i := strings.Index(s[from:], tok)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(tok)
		if (i == 0 || !part(s[i-1])) && (end == len(s) || !part(s[end])) {
			return true
		}
		from = i + 1
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isNameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || isDigit(c) || c == '-' || c == '_'
}

// memberEngine reads the engine a member names by its resource path.
func (st *gcpState) memberEngine(m string) (string, bool) {
	_, tail, ok := strings.Cut(m, "/resources/aiplatform/")
	if !ok {
		return "", false
	}
	seg := strings.SplitN(tail, "/", 7)
	if len(seg) < 6 {
		return "", false
	}
	id := seg[5]
	if i := strings.IndexAny(id, "?#"); i >= 0 {
		id = id[:i]
	}
	e, ok := parseEngine(strings.Join(append(seg[:5:5], id), "/"), true)
	if !ok || e.project != st.id && e.project != st.number {
		return "", false
	}
	e.project = st.number
	return e.path(), true
}

func (r *reader) gcpFinish(st *gcpState) error {
	rows := &r.imp.Rows
	known := func(role string) bool {
		return r.opt.Catalog != nil && r.opt.Catalog.CloudLookup("gcp", role).Known
	}
	saByLower := map[string][]string{}
	principals := map[string]string{} // engine path -> identity
	var allPrincipals, allIDs []string
	seenID := map[string]bool{}
	for _, a := range rows.Agents {
		for _, id := range a.Identities {
			if !seenID[id.ID] {
				seenID[id.ID] = true
				allIDs = append(allIDs, id.ID)
			}
			if id.ID == gcpPrincipalPrefix+a.Resource {
				if principals[a.Resource] == "" {
					allPrincipals = append(allPrincipals, id.ID)
				}
				principals[a.Resource] = id.ID
			} else if l := strings.ToLower(id.ID); !slices.Contains(saByLower[l], id.ID) {
				saByLower[l] = append(saByLower[l], id.ID)
			}
		}
	}
	slices.Sort(allIDs)
	slices.Sort(allPrincipals)
	resource := "projects/" + st.id
	matchedID := map[string]bool{}
	grantSeen := map[string]bool{}
	missingRoles := map[string]bool{}
	expanded := map[string]bool{}
	spread := map[string]bool{}
	var groups, setMatched, conds int
	public, publicFile := false, 0
	if st.policyGiven {
		for _, b := range st.bindings {
			direct := map[string]bool{}
			via := map[string]bool{}
			isPublic := false
			for _, m := range b.members {
				switch {
				case m == "allUsers" || m == "allAuthenticatedUsers":
					isPublic = true
				case strings.HasPrefix(m, "group:"):
					groups++
				case strings.HasPrefix(strings.ToLower(m), "serviceaccount:"):
					for _, id := range saByLower[strings.ToLower(m[len("serviceAccount:"):])] {
						direct[id] = true
					}
				default:
					if path, ok := st.memberEngine(m); ok {
						if id := principals[path]; id != "" {
							direct[id] = true
						}
					} else if strings.HasPrefix(m, "principalSet://") && (containsToken(m, st.number, isDigit) || containsToken(m, st.id, isNameChar)) {
						if k := b.role + "\x00" + fmt.Sprint(b.cond) + "\x00set"; !spread[k] {
							spread[k] = true
							for _, id := range allPrincipals {
								via[id] = true
							}
						}
						setMatched++
					}
				}
			}
			if k := b.role + "\x00" + fmt.Sprint(b.cond) + "\x00all"; slices.Contains(b.bad, "members") && !spread[k] {
				spread[k] = true
				for _, id := range allIDs {
					via[id] = true
				}
			}
			if b.cond {
				conds++
			}
			if isPublic && slices.Contains(gcpQueryRoles, b.role) && !public {
				public, publicFile = true, b.file
			}
			ids := map[string]bool{}
			for id := range direct {
				ids[id] = false
			}
			for id := range via {
				if _, ok := ids[id]; !ok {
					ids[id] = true
				}
			}
			if len(ids) == 0 {
				continue
			}
			var actions []string
			if b.role == "" {
				actions = []string{"policy-unreadable"}
			} else {
				def := st.roles[b.role]
				defined := def != nil && !def.deleted
				if !defined || known(b.role) || def.unreadable {
					actions = append(actions, b.role)
				}
				if defined {
					actions = append(actions, def.perms...)
				}
				if !defined && !strings.HasPrefix(b.role, "roles/") {
					missingRoles[b.role] = true
				}
			}
			for _, id := range slices.Sorted(mapKeys(ids)) {
				matchedID[id] = true
				cond := b.cond || ids[id]
				if k := id + "\x00" + b.role + "\x00" + fmt.Sprint(cond); expanded[k] {
					continue
				} else {
					expanded[k] = true
				}
				for _, act := range actions {
					key := strings.Join([]string{id, act, fmt.Sprint(cond)}, "\x00")
					if grantSeen[key] {
						continue
					}
					grantSeen[key] = true
					if len(rows.Grants) >= MaxRows {
						return &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("more than %d grants in the policy; the limit is %d rows", MaxRows, MaxRows)}
					}
					rows.Grants = append(rows.Grants, Grant{Where: Where{File: b.file, Unreadable: b.bad}, Identity: id, Action: act, Resource: resource, Conditional: cond})
				}
			}
		}
	}
	for i := range rows.Agents {
		a := &rows.Agents[i]
		for j := range a.Identities {
			id := &a.Identities[j]
			switch {
			case !st.policyGiven:
				id.Resolved = Unknown
			case matchedID[id.ID]:
				id.Resolved = Yes
			default:
				id.Resolved = No
			}
		}
		if public {
			rows.Endpoints = append(rows.Endpoints, Endpoint{Where: Where{File: publicFile}, Agent: a.Resource, Authentication: AuthNone, Exposure: "public"})
		}
	}
	r.gcpNotices(st, groups, setMatched, conds, len(missingRoles))
	return nil
}

func (r *reader) gcpNotices(st *gcpState, groups, sets, conds, missing int) {
	rows := &r.imp.Rows
	if st.policyGiven || st.rolesGiven {
		r.notice("a Google Cloud policy file names no project: only your choice of --tenant and --account says whose it is")
	}
	if !st.policyGiven {
		for _, rule := range []string{"MS-083", "MS-084", "MS-085"} {
			r.notEvaluated(rule, "no gcp-policy file was given, so what the agents' identities may do is not known")
		}
		r.notice("what the agents' identities may do is not examined: no gcp-policy file was given")
	}
	r.notEvaluated("MS-022", "Google Cloud agent resources list no tools")
	r.notEvaluated("MS-023", "Google Cloud agent resources list no tools")
	if groups > 0 {
		r.notice(fmt.Sprintf("%d policy members are groups; groups were not examined, so what an agent gets through a group is not shown", groups))
	}
	if sets > 0 {
		r.notice(fmt.Sprintf("%d policy members are a principalSet of this project; they are given to every agent with its own identity as conditional grants, and that member form is unconfirmed", sets))
	}
	if conds > 0 {
		r.notice(fmt.Sprintf("%d bindings have a condition; conditions are not evaluated, so those grants may be narrower", conds))
	}
	if missing > 0 {
		r.notice(fmt.Sprintf("%d custom roles in the policy are not in gcp-roles; what they allow is unknown", missing))
	}
	shared, own, fromAssets := 0, 0, 0
	for _, a := range rows.Agents {
		for _, id := range a.Identities {
			switch {
			case strings.HasSuffix(id.ID, "@"+gcpServiceAgentDomain):
				shared++
			case strings.HasPrefix(id.ID, gcpPrincipalPrefix):
				own++
			}
		}
		if !st.fromAgents[a.Resource] {
			fromAssets++
		}
	}
	if shared > 0 {
		r.notice(fmt.Sprintf("%d agents have no service account and share the permissions of the Agent Engine service agent", shared))
	}
	if own > 0 {
		r.notice(fmt.Sprintf("%d agents use an agent identity, a preview feature: their grants are the bindings whose member holds the agent's resource path", own))
	}
	if fromAssets > 0 {
		r.notice(fmt.Sprintf("%d reasoning engines are in gcp-assets and not in gcp-agents; their identity and tools are unknown", fromAssets))
	}
	if len(r.by[GCPAgents]) == 0 {
		r.notice("agents are read from the asset search only: no gcp-agents file was given")
	}
	if st.ownerCut > 0 {
		r.notice(fmt.Sprintf("%d owner labels beyond %d on an agent were dropped", st.ownerCut, gcpMaxOwnerTags))
	}
	if len(r.by[GCPEvents]) > 0 && st.createSeen == 0 {
		r.notice("gcp-events holds no create event of a reasoning engine; the method name of that event is unconfirmed")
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
	seen := map[string]bool{}
	rows.Secrets = slices.DeleteFunc(rows.Secrets, func(s Secret) bool {
		k := s.Agent + "\x00" + s.KeyName + "\x00" + s.Fingerprint
		dup := seen[k]
		seen[k] = true
		return dup
	})
}
