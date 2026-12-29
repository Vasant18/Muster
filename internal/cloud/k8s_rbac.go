package cloud

import (
	"fmt"
	"slices"
	"strings"
)

type k8sRule struct{ verbs, resources, names []string }

type k8sRole struct {
	rules []k8sRule
	bad   []string
	file  int
}

type k8sSubject struct{ kind, name, ns string }

type k8sBinding struct {
	cluster  bool
	ns       string
	roleKind string
	roleName string
	subs     []k8sSubject
	file     int
	bad      []string
}

type k8sSubjRows struct {
	rows     []Grant
	resolved bool
}

func (st *k8sState) roleKey(kind, ns, name string) string { return kind + "\x00" + ns + "\x00" + name }

// validRuleName tells whether a verb or resource can be part of an action.
func validRuleName(s string) bool {
	return s != "" && len(s) <= 253 && !hasControl(s) && !strings.ContainsAny(s, " \t")
}

func (r *reader) k8sRBAC(f *fileData, st *k8sState) error {
	return r.k8sEach(f, func(c *cur, it node, lk string) error {
		kind := c.k8sKind(it, lk)
		meta := c.obj(it, "metadata")
		name, ns := c.str(meta, "name"), c.str(meta, "namespace")
		f.element(kind != "")
		switch kind {
		case "Role", "ClusterRole":
			if !validK8sName(name) || (kind == "Role" && !validK8sName(ns)) {
				r.skip(K8sRBAC)
				return nil
			}
			if kind == "Role" {
				r.k8sInNamespace(st, "Role/"+ns+"/"+name, ns)
			} else {
				ns = ""
			}
			key := st.roleKey(kind, ns, name)
			role := st.roles[key]
			if role == nil {
				role = &k8sRole{file: f.idx}
				st.roles[key] = role
			}
			c.f.get(it, "aggregationRule")
			for _, rule := range c.list(it, "rules") {
				role.rules = append(role.rules, k8sRule{verbs: st.ruleNames(c, rule, "verbs"), resources: st.ruleNames(c, rule, "resources"),
					names: c.strs(rule, "resourceNames")})
				c.f.get(rule, "apiGroups")
				c.f.get(rule, "nonResourceURLs")
			}
			role.bad = f.mergeBad(role.bad, c.bad)
		case "RoleBinding", "ClusterRoleBinding":
			if kind == "RoleBinding" && !validK8sName(ns) {
				r.skip(K8sRBAC)
				return nil
			}
			b := &k8sBinding{cluster: kind == "ClusterRoleBinding", ns: ns, file: f.idx}
			if b.cluster {
				b.ns = ""
			} else {
				r.k8sInNamespace(st, "RoleBinding/"+ns+"/"+name, ns)
			}
			ref := c.obj(it, "roleRef")
			b.roleKind, b.roleName = c.str(ref, "kind"), c.str(ref, "name")
			c.str(ref, "apiGroup")
			for _, s := range c.list(it, "subjects") {
				b.subs = append(b.subs, k8sSubject{kind: c.str(s, "kind"), name: c.str(s, "name"), ns: c.str(s, "namespace")})
				c.str(s, "apiGroup")
			}
			b.bad = f.mergeBad(nil, c.bad)
			st.bindings = append(st.bindings, b)
		case "":
			r.skip(K8sRBAC)
		default:
			st.other++
		}
		return nil
	})
}

// ruleNames reads the verbs or resources of a rule and drops what cannot be
// part of an action, with a note on the row.
func (st *k8sState) ruleNames(c *cur, rule node, key string) []string {
	var out []string
	for _, s := range c.strs(rule, key) {
		if !validRuleName(s) {
			st.badRule++
			c.flag(key)
			continue
		}
		out = append(out, s)
	}
	return dedupe(out)
}

// k8sSubjectKeys are the places a binding can name a service account: the
// account, and the groups every account is in.
func k8sSubjectKeys(ns, sa string) []string {
	return []string{"sa:" + ns + "/" + sa, "g:system:serviceaccounts", "g:system:serviceaccounts:" + ns, "g:system:authenticated"}
}

// k8sIndexBindings files each binding under the subjects it names.
func (st *k8sState) k8sIndexBindings() map[string][]*k8sBinding {
	idx := map[string][]*k8sBinding{}
	for _, b := range st.bindings {
		for _, s := range b.subs {
			key := ""
			switch s.kind {
			case "ServiceAccount":
				ns := s.ns
				if ns == "" {
					ns = b.ns
				}
				if ns != "" && s.name != "" {
					key = "sa:" + ns + "/" + s.name
				}
			case "Group":
				key = "g:" + s.name
			case "User":
				if rest, ok := strings.CutPrefix(s.name, "system:serviceaccount:"); ok {
					if ns, name, ok := strings.Cut(rest, ":"); ok && ns != "" && name != "" {
						key = "sa:" + ns + "/" + name
					}
				}
			}
			if l := idx[key]; key != "" && (len(l) == 0 || l[len(l)-1] != b) {
				idx[key] = append(l, b)
			}
		}
	}
	return idx
}

// k8sGrants writes the grants of every service account a workload runs as.
// An account whose token no workload mounts has none of its bindings
// written; a privileged container is a grant either way.
func (r *reader) k8sGrants(st *k8sState, idents map[string]*k8sIdent) error {
	rbac := len(r.by[K8sRBAC]) > 0
	var idx map[string][]*k8sBinding
	if rbac {
		idx = st.k8sIndexBindings()
	}
	cache := map[string]*k8sSubjRows{}
	for _, key := range slices.Sorted(mapKeys(idents)) {
		id := idents[key]
		id.resolved = Unknown
		if rbac {
			id.resolved = Yes
			seen := map[string]bool{}
			for _, sk := range k8sSubjectKeys(id.ns, id.sa) {
				sr := cache[sk]
				if sr == nil {
					var err error
					if sr, err = r.k8sSubjectRows(st, idx[sk]); err != nil {
						return err
					}
					cache[sk] = sr
				}
				if !sr.resolved {
					id.resolved = No
				}
				if !id.mounted {
					continue
				}
				for _, g := range sr.rows {
					if k := g.Action + "\x00" + g.Resource; !seen[k] {
						seen[k] = true
						g.Identity = key
						if err := r.k8sAddGrant(st, g); err != nil {
							return err
						}
					}
				}
			}
		}
		if id.priv {
			g := Grant{Where: Where{File: id.privFile}, Identity: key, Action: "pod.privileged", Resource: "namespace/" + id.ns, Policy: "securityContext.privileged"}
			if err := r.k8sAddGrant(st, g); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *reader) k8sAddGrant(st *k8sState, g Grant) error {
	if st.grants++; st.grants > MaxRows {
		return &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("more than %d grants in the bindings; the limit is %d rows", MaxRows, MaxRows)}
	}
	r.imp.Rows.Grants = append(r.imp.Rows.Grants, g)
	return nil
}

// k8sSubjectRows gives what the bindings of one subject grant, once each, and
// whether every role they name is known.
func (r *reader) k8sSubjectRows(st *k8sState, bs []*k8sBinding) (*k8sSubjRows, error) {
	out := &k8sSubjRows{resolved: true}
	seen := map[string]bool{}
	done := map[string]bool{}
	for _, b := range bs {
		k := b.roleKind + "\x00" + b.roleName + "\x00" + b.ns
		if done[k] {
			continue
		}
		done[k] = true
		rows, ok, err := r.k8sBindingRows(st, b)
		if err != nil {
			return nil, err
		}
		if !ok {
			out.resolved = false
		}
		for _, g := range rows {
			if k := g.Action + "\x00" + g.Resource; !seen[k] {
				seen[k] = true
				out.rows = append(out.rows, g)
			}
		}
	}
	return out, nil
}

// k8sBindingRows expands the role of one binding into one grant for each verb
// and resource. A RoleBinding gives them in its namespace only, even for a
// ClusterRole. The cluster-admin role is read as everything when the export
// has no such role; any other role that is missing leaves the account
// unresolved.
func (r *reader) k8sBindingRows(st *k8sState, b *k8sBinding) ([]Grant, bool, error) {
	scope := "cluster"
	if !b.cluster {
		scope = "namespace/" + b.ns
	}
	var role *k8sRole
	switch {
	case b.roleKind == "ClusterRole":
		role = st.roles[st.roleKey("ClusterRole", "", b.roleName)]
	case b.roleKind == "Role" && !b.cluster:
		role = st.roles[st.roleKey("Role", b.ns, b.roleName)]
	}
	policy := b.roleKind + "/" + b.roleName
	if role == nil {
		if b.roleKind == "ClusterRole" && b.roleName == "cluster-admin" {
			return []Grant{{Where: Where{File: b.file, Unreadable: b.bad}, Action: "* *", Resource: scope, Policy: policy}}, true, nil
		}
		return nil, false, nil
	}
	f := r.files[role.file]
	w := Where{File: role.file, Unreadable: f.mergeBad(role.bad, b.bad)}
	var out []Grant
	seen := map[string]bool{}
	for _, rule := range role.rules {
		if n := len(rule.verbs) * len(rule.resources); n > MaxRows || len(out)+n > 2*MaxRows {
			return nil, false, refuse(f, CodeTooLarge, "a role gives %d verb and resource pairs; the limit is %d rows", n, MaxRows)
		}
		suffix := st.namesSuffix(rule.names)
		for _, v := range rule.verbs {
			for _, res := range rule.resources {
				g := Grant{Where: w, Action: v + " " + res, Resource: scope + suffix, Policy: policy}
				if k := g.Action + "\x00" + g.Resource; !seen[k] {
					seen[k] = true
					out = append(out, g)
				}
			}
		}
	}
	return out, true, nil
}

// namesSuffix is the part of a grant's resource that names the objects a rule
// is limited to. A grant holds a bounded part of the names; the rest is counted.
func (st *k8sState) namesSuffix(names []string) string {
	if len(names) == 0 {
		return ""
	}
	names = dedupe(names)
	slices.Sort(names)
	var b strings.Builder
	b.WriteByte('#')
	for i, n := range names {
		if b.Len()+len(n)+1 > MaxString/2 {
			st.cutNames += len(names) - i
			break
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(n)
	}
	return b.String()
}
