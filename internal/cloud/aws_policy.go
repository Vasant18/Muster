package cloud

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

func (r *reader) awsRoles(f *fileData, st *awsState) error {
	for _, page := range f.docs {
		c := f.cur()
		if f.errorShape(page) {
			return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		if page.Kind != parse.Map || f.get(page, "RoleDetailList") == nil {
			return refuse(f, CodeMissingField, "no RoleDetailList")
		}
		roles := c.list(page, "RoleDetailList")
		f.page("", c.awsMarker(page))
		f.get(page, "UserDetailList")
		f.get(page, "GroupDetailList")
		for _, p := range c.list(page, "Policies") {
			c := f.cur()
			arn, name := c.str(p, "Arn"), c.str(p, "PolicyName")
			if arn == "" {
				continue
			}
			if err := r.awsAccount(f, "a policy ARN", arn, true); err != nil {
				return err
			}
			want := c.str(p, "DefaultVersionId")
			var doc node
			for _, v := range c.list(p, "PolicyVersionList") {
				id := c.str(v, "VersionId")
				def, _ := c.boolean(v, "IsDefaultVersion")
				if d := f.get(v, "Document"); d != nil && (def || (want != "" && id == want)) {
					doc = d
				}
			}
			st.policies[arn] = &awsPolicy{doc: doc, file: f, name: name}
		}
		for _, role := range roles {
			c := f.cur()
			arn := c.str(role, "Arn")
			f.element(arn != "")
			if arn == "" {
				r.skip(AWSRoles)
				continue
			}
			if err := r.awsAccount(f, "a role ARN", arn, false); err != nil {
				return err
			}
			rl := st.roles[arn]
			if rl == nil {
				rl = &awsRole{arn: arn}
				st.roles[arn] = rl
			}
			c.str(role, "RoleName")
			f.get(role, "AssumeRolePolicyDocument")
			for _, t := range c.list(role, "Tags") {
				rl.tags = append(rl.tags, pair{c.str(t, "Key"), c.str(t, "Value")})
			}
			if f.get(role, "PermissionsBoundary") != nil {
				rl.boundary = true
			}
			for _, ip := range c.list(role, "RolePolicyList") {
				name := c.str(ip, "PolicyName")
				r.awsPolicyGrants(f, st, rl, name, f.get(ip, "PolicyDocument"))
			}
			for _, ap := range c.list(role, "AttachedManagedPolicies") {
				name, parn := c.str(ap, "PolicyName"), c.str(ap, "PolicyArn")
				if parn != "" {
					if err := r.awsAccount(f, "a policy ARN", parn, true); err != nil {
						return err
					}
				}
				rl.attached = append(rl.attached, attachedPolicy{name: name, arn: parn})
			}
			rl.where = Where{File: f.idx, Unreadable: dedupe(append(rl.where.Unreadable, c.bad...))}
			if st.err != nil {
				return st.err
			}
		}
	}
	return nil
}

// awsAttached adds the grants of a managed policy a role has attached. The
// policy list may come in a later page than the role, so this runs once every
// file is read.
func (r *reader) awsAttached(st *awsState, rl *awsRole, ap attachedPolicy) {
	name := ap.name
	if name == "" {
		name = ap.arn
	}
	if a, ok := parseARN(ap.arn); ok && a.account == "aws" && a.resource == "policy/AdministratorAccess" {
		r.awsGrant(st, rl, rl.where.File, "*", "*", false, "AdministratorAccess")
		return
	}
	p := st.policies[ap.arn]
	if p == nil || p.doc == nil {
		r.awsGrant(st, rl, rl.where.File, "policy-not-exported", "*", false, name)
		return
	}
	r.awsPolicyGrants(p.file, st, rl, name, p.doc)
}

// awsGrant adds one grant to a role, once. The role's permission boundary
// makes every grant conditional: it is not evaluated.
func (r *reader) awsGrant(st *awsState, rl *awsRole, file int, action, resource string, cond bool, policy string) {
	g := Grant{Where: Where{File: file}, Identity: rl.arn, Action: action, Resource: resource, Conditional: cond || rl.boundary, Policy: policy}
	key := strings.Join([]string{g.Action, g.Resource, g.Policy, fmt.Sprint(g.Conditional, g.Negated)}, "\x00")
	if rl.seen[key] {
		return
	}
	if rl.seen == nil {
		rl.seen = map[string]bool{}
	}
	rl.seen[key] = true
	if st.grants++; st.grants > MaxRows && st.err == nil {
		st.err = &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("more than %d grants in the roles; the limit is %d rows", MaxRows, MaxRows)}
	}
	if st.err == nil {
		rl.grants = append(rl.grants, g)
	}
}

// awsPolicyGrants expands one policy document into grants of a role. A policy
// that does not decode gives one grant that no catalogue entry matches. Deny
// statements are not evaluated. NotAction and NotResource in an allow
// statement are read as everything.
func (r *reader) awsPolicyGrants(f *fileData, st *awsState, rl *awsRole, name string, doc node) {
	file := f.idx
	unreadable := func(cond bool) { r.awsGrant(st, rl, file, "policy-unreadable", "*", cond, name) }
	if doc != nil && doc.Kind == parse.String && !doc.Cut {
		if text, err := url.PathUnescape(doc.Value); err == nil {
			doc = f.embedded(text)
		} else {
			doc = nil
		}
	}
	if doc == nil || doc.Kind != parse.Map {
		unreadable(false)
		return
	}
	var stmts []node
	switch s := f.get(doc, "Statement"); {
	case s != nil && s.Kind == parse.Map:
		stmts = []node{s}
	case s != nil && s.Kind == parse.List:
		stmts = f.items(s)
	default:
		unreadable(false)
		return
	}
	f.get(doc, "Version")
	f.get(doc, "Id")
	for _, s := range stmts {
		sc := f.cur()
		if s.Kind != parse.Map {
			unreadable(false)
			continue
		}
		effect := sc.str(s, "Effect")
		cond := f.get(s, "Condition") != nil
		f.get(s, "Sid")
		actions, hasA := sc.listOrOne(s, "Action")
		_, hasNA := sc.listOrOne(s, "NotAction")
		resources, hasR := sc.listOrOne(s, "Resource")
		_, hasNR := sc.listOrOne(s, "NotResource")
		if strings.EqualFold(effect, "Deny") {
			continue
		}
		if !strings.EqualFold(effect, "Allow") || len(sc.bad) > 0 || (!hasA && !hasNA) {
			unreadable(cond)
		}
		if hasNA || hasNR {
			r.awsGrantNegated(st, rl, file, cond, name)
			continue
		}
		if !hasR || len(resources) == 0 {
			resources = []string{"*"}
		}
		actions, resources = dedupe(actions), dedupe(resources)
		if len(actions)*len(resources) > 2000 {
			r.notice(fmt.Sprintf("a policy statement lists %d actions and %d resources; its resources are read as *", len(actions), len(resources)))
			resources = []string{"*"}
		}
		for _, a := range actions {
			for _, rs := range resources {
				r.awsGrant(st, rl, file, a, rs, cond, name)
			}
		}
	}
}

func (r *reader) awsGrantNegated(st *awsState, rl *awsRole, file int, cond bool, policy string) {
	key := "negated\x00" + policy + fmt.Sprint(cond)
	if rl.seen[key] {
		return
	}
	if rl.seen == nil {
		rl.seen = map[string]bool{}
	}
	rl.seen[key] = true
	if st.grants++; st.grants > MaxRows && st.err == nil {
		st.err = &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("more than %d grants in the roles; the limit is %d rows", MaxRows, MaxRows)}
	}
	if st.err == nil {
		rl.grants = append(rl.grants, Grant{Where: Where{File: file}, Identity: rl.arn, Action: "*", Resource: "*",
			Conditional: cond || rl.boundary, Negated: true, Policy: policy})
	}
}
