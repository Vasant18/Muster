package cloud

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// lastApplied can repeat a whole object with its values. It is never read.
const lastApplied = "kubectl.kubernetes.io/last-applied-configuration"

// maxSelectorWork bounds the label comparisons of Service selectors.
var maxSelectorWork = 50_000_000

type k8sState struct {
	nsSeen      map[string]bool
	nsTags      map[string][]OwnerTag
	nsRepo      map[string]string
	kubeUIDs    []string
	kubeFile    *fileData
	sas         map[string]*k8sSA
	roles       map[string]*k8sRole
	bindings    []*k8sBinding
	services    []*k8sService
	ingressed   map[string]bool
	podIDs      map[string][]string
	podAccounts map[string]bool
	remotes     map[string]*k8sRemote
	objs        map[string]*k8sObj
	examined    []*k8sObj
	sigWords    map[string]bool
	secretSeen  map[string]bool
	unlisted    map[string]bool
	other       int
	badRule     int
	cutNames    int
	cutLists    int
	cutOwners   int
	noRemote    int
	grants      int
}

func newK8sState(r *reader) *k8sState {
	st := &k8sState{nsSeen: map[string]bool{}, nsTags: map[string][]OwnerTag{}, nsRepo: map[string]string{}, sas: map[string]*k8sSA{},
		roles: map[string]*k8sRole{}, ingressed: map[string]bool{}, podIDs: map[string][]string{},
		podAccounts: map[string]bool{}, remotes: map[string]*k8sRemote{}, objs: map[string]*k8sObj{}, sigWords: map[string]bool{},
		secretSeen: map[string]bool{}, unlisted: map[string]bool{}}
	if r.opt.Catalog != nil {
		for _, s := range r.opt.Catalog.CloudSignals {
			for _, w := range s.CommandWords {
				st.sigWords[strings.ToLower(w)] = true
			}
		}
	}
	return st
}

func (r *reader) readKubernetes() error {
	st := newK8sState(r)
	steps := []struct {
		kind Kind
		read func(*fileData, *k8sState) error
	}{
		{K8sNamespaces, r.k8sNamespaces}, {K8sServiceAccounts, r.k8sServiceAccounts}, {K8sRBAC, r.k8sRBAC},
		{K8sNetwork, r.k8sNetwork}, {K8sPodIdentity, r.k8sPodIdentity}, {K8sCustom, r.k8sCustom}, {K8sWorkloads, r.k8sWorkloads},
	}
	for _, s := range steps {
		for _, f := range r.by[s.kind] {
			if err := s.read(f, st); err != nil {
				return err
			}
			if err := f.requiredCheck(string(s.kind)); err != nil {
				return err
			}
		}
		r.k8sJoinPages(s.kind)
		if s.kind == K8sNamespaces {
			if err := r.k8sBindCluster(st); err != nil {
				return err
			}
		}
	}
	return r.k8sFinish(st)
}

// k8sJoinPages lets a page of one file of a kind close the marker of another
// file of the same kind: a kind given twice means more pages of the same thing.
func (r *reader) k8sJoinPages(kind Kind) {
	files := r.by[kind]
	closed := slices.ContainsFunc(files, func(f *fileData) bool { c := f.chains[""]; return c != nil && c.last > 0 })
	if !closed {
		return
	}
	for _, f := range files {
		if f.open() {
			f.page("", false)
		}
	}
}

// k8sBindCluster checks the cluster the namespaces belong to: the uid of the
// kube-system namespace is the cluster ID the operator gave.
func (r *reader) k8sBindCluster(st *k8sState) error {
	if len(st.kubeUIDs) == 0 {
		return refuse(r.by[K8sNamespaces][0], CodeMissingField, "k8s-namespaces has no kube-system namespace, so the cluster cannot be checked")
	}
	for _, uid := range st.kubeUIDs {
		switch {
		case uid == "":
			return refuse(st.kubeFile, CodeMissingField, "the kube-system namespace has no uid")
		case uid != r.opt.Account:
			return refuse(st.kubeFile, CodeAccount, "the kube-system namespace has another uid than --account")
		}
	}
	return nil
}

// validK8sName tells whether a name can be part of an identifier.
func validK8sName(s string) bool {
	return s != "" && len(s) <= 253 && !strings.Contains(s, "/") && !hasControl(s)
}

// k8sEach reads every element of every document of a file: the items of a
// list, or a document that is one object.
func (r *reader) k8sEach(f *fileData, fn func(c *cur, it node, listKind string) error) error {
	for _, doc := range f.docs {
		c := f.cur()
		if f.errorShape(doc) {
			return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		if doc.Kind != parse.Map {
			f.element(false)
			continue
		}
		items := f.get(doc, "items")
		if items == nil {
			if err := fn(c, doc, ""); err != nil {
				return err
			}
			continue
		}
		if items.Kind != parse.List {
			f.element(false)
			continue
		}
		listKind := c.str(doc, "kind")
		meta := c.obj(doc, "metadata")
		f.page("", c.k8sMore(meta, "continue") || c.k8sMore(meta, "remainingItemCount"))
		for _, it := range f.items(items) {
			c := f.cur()
			if it.Kind != parse.Map {
				f.element(false)
				r.skip(f.file.Kind)
				continue
			}
			if err := fn(c, it, listKind); err != nil {
				return err
			}
		}
	}
	return nil
}

// k8sMore reports whether a member that says more items follow is set. A
// member of another kind is read as set.
func (c *cur) k8sMore(meta node, key string) bool {
	v := c.f.get(meta, key)
	switch {
	case v == nil:
		return false
	case v.Kind == parse.String && !v.Cut:
		return v.Value != ""
	case v.Kind == parse.Number:
		n, err := strconv.ParseFloat(v.Value, 64)
		return err != nil || n != 0
	}
	c.flag(key)
	return true
}

// k8sKind is the kind of an item. An item of a typed list may leave it out.
func (c *cur) k8sKind(it node, listKind string) string {
	k := c.str(it, "kind")
	if k == "" && listKind != "List" && strings.HasSuffix(listKind, "List") {
		k = strings.TrimSuffix(listKind, "List")
	}
	return k
}

// k8sTags reads the labels and then the annotations of an object. The
// last-applied annotation is skipped without being looked at.
func (c *cur) k8sTags(meta node) []pair {
	out := c.strMap(meta, "labels")
	v := c.f.get(meta, "annotations")
	if v == nil {
		return out
	}
	if v.Kind != parse.Map {
		c.flag("annotations")
		return out
	}
	for _, e := range v.Entries {
		if e.Key == lastApplied {
			continue
		}
		c.f.used[e.Value] = true
		switch {
		case e.Value.Kind == parse.String && !e.Value.Cut:
			out = append(out, pair{e.Key, e.Value.Value})
		case e.Value.Kind == parse.Null:
		default:
			c.flag("annotations")
		}
	}
	return out
}

// mergeBad joins lists of unreadable member names within the row limit.
func (f *fileData) mergeBad(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if slices.Contains(out, s) {
			continue
		}
		if len(out) >= MaxUnreadable {
			f.lost++
			continue
		}
		out = append(out, s)
	}
	return out
}

// inNamespace notes an object in a namespace that k8s-namespaces does not list.
func (r *reader) k8sInNamespace(st *k8sState, id, ns string) {
	if !st.nsSeen[ns] {
		st.unlisted[id] = true
	}
	r.loc(ns)
}

func (r *reader) k8sNamespaces(f *fileData, st *k8sState) error {
	return r.k8sEach(f, func(c *cur, it node, lk string) error {
		kind := c.k8sKind(it, lk)
		meta := c.obj(it, "metadata")
		name, uid := c.str(meta, "name"), c.str(meta, "uid")
		f.element(validK8sName(name) && (kind == "" || kind == "Namespace"))
		switch {
		case !validK8sName(name):
			r.skip(K8sNamespaces)
			return nil
		case kind != "" && kind != "Namespace":
			st.other++
			return nil
		}
		st.nsSeen[name] = true
		r.loc(name)
		tags := c.k8sTags(meta)
		for _, t := range ownerTags(tags, "namespace") {
			switch {
			case slices.Contains(st.nsTags[name], t):
			case len(st.nsTags[name]) >= 100:
				st.cutOwners++
			default:
				st.nsTags[name] = append(st.nsTags[name], t)
			}
		}
		if repo := repoTag(tags); repo != "" && st.nsRepo[name] == "" {
			st.nsRepo[name] = repo
		}
		if name == "kube-system" {
			st.kubeUIDs = append(st.kubeUIDs, uid)
			if st.kubeFile == nil {
				st.kubeFile = f
			}
		}
		return nil
	})
}

type k8sSA struct {
	mount Tristate // automountServiceAccountToken: yes, no, or unknown when unset
	cloud []string
}

var k8sCloudAnnotations = []string{"eks.amazonaws.com/role-arn", "azure.workload.identity/client-id", "iam.gke.io/gcp-service-account"}

func (r *reader) k8sServiceAccounts(f *fileData, st *k8sState) error {
	return r.k8sEach(f, func(c *cur, it node, lk string) error {
		kind := c.k8sKind(it, lk)
		meta := c.obj(it, "metadata")
		name, ns := c.str(meta, "name"), c.str(meta, "namespace")
		ok := validK8sName(name) && validK8sName(ns)
		f.element(ok && (kind == "" || kind == "ServiceAccount"))
		switch {
		case !ok:
			r.skip(K8sServiceAccounts)
			return nil
		case kind != "" && kind != "ServiceAccount":
			st.other++
			return nil
		}
		r.k8sInNamespace(st, "ServiceAccount/"+ns+"/"+name, ns)
		mount := Unknown
		if v, set := c.boolean(it, "automountServiceAccountToken"); set {
			mount = No
			if v {
				mount = Yes
			}
		}
		var cloud []string
		for _, t := range c.k8sTags(meta) {
			if slices.Contains(k8sCloudAnnotations, t.k) && t.v != "" {
				cloud = upsert(cloud, t.v)
			}
		}
		key := ns + "/" + name
		sa := st.sas[key]
		if sa == nil {
			st.sas[key] = &k8sSA{mount: mount, cloud: cloud}
			return nil
		}
		if mountRank(mount) > mountRank(sa.mount) {
			sa.mount = mount
		}
		for _, id := range cloud {
			if len(sa.cloud) >= 100 {
				st.cutOwners++
				break
			}
			sa.cloud = upsert(sa.cloud, id)
		}
		return nil
	})
}

// mountRank orders what a token setting allows: a set value that mounts wins
// over an unset one, which wins over one that does not.
func mountRank(t Tristate) int {
	switch t {
	case Yes:
		return 2
	case Unknown:
		return 1
	}
	return 0
}

func (r *reader) k8sPodIdentity(f *fileData, st *k8sState) error {
	for _, doc := range f.docs {
		c := f.cur()
		if f.errorShape(doc) {
			return refuse(f, CodeNotExport, "the file is a vendor error response, not an export")
		}
		var list []node
		switch l, one := f.get(doc, "associations"), f.get(doc, "association"); {
		case l != nil && l.Kind == parse.List:
			list = f.items(l)
			f.page("", c.str(doc, "nextToken") != "")
		case one != nil && one.Kind == parse.Map:
			list = []node{one}
		default:
			f.element(false)
			continue
		}
		for _, a := range list {
			c := f.cur()
			if a.Kind != parse.Map {
				f.element(false)
				r.skip(K8sPodIdentity)
				continue
			}
			ns, sa := c.str(a, "namespace"), c.str(a, "serviceAccount")
			f.element(validK8sName(ns) && validK8sName(sa))
			c.str(a, "associationArn")
			c.str(a, "clusterName")
			c.str(a, "associationId")
			if !validK8sName(ns) || !validK8sName(sa) {
				r.skip(K8sPodIdentity)
				continue
			}
			for _, key := range []string{"roleArn", "targetRoleArn"} {
				arn := c.str(a, key)
				if arn == "" {
					continue
				}
				p, ok := parseARN(arn)
				if !ok {
					c.flag(key)
					continue
				}
				st.podIDs[ns+"/"+sa] = append(st.podIDs[ns+"/"+sa], arn)
				if isAccountNumber(p.account) {
					st.podAccounts[p.account] = true
				}
			}
		}
	}
	return nil
}

func isAccountNumber(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// k8sFinish links the objects, writes the rows that depend on several files
// and notes what the files could not say.
func (r *reader) k8sFinish(st *k8sState) error {
	idents := r.k8sExamine(st)
	if err := r.k8sGrants(st, idents); err != nil {
		return err
	}
	r.k8sFinishAgents(st, idents)
	if err := r.k8sEndpoints(st); err != nil {
		return err
	}
	r.notice("Kubernetes object lists name no cluster: only your choice of --tenant and --account says whose they are")
	if n := len(st.unlisted); n > 0 {
		r.notice(fmt.Sprintf("%d objects are in a namespace that k8s-namespaces does not list", n))
	}
	if st.other > 0 {
		r.notice(fmt.Sprintf("%d objects are of a kind that their file does not hold and were not read", st.other))
	}
	if st.badRule > 0 {
		r.notice(fmt.Sprintf("%d verbs or resources of RBAC rules were not valid names and were left out", st.badRule))
	}
	if st.cutNames > 0 {
		r.notice(fmt.Sprintf("%d resource names were left out of grants (a grant holds %d bytes of them)", st.cutNames, MaxString/2))
	}
	if st.cutLists > 0 {
		r.notice(fmt.Sprintf("%d names or images beyond %d per workload were left out", st.cutLists, MaxRows))
	}
	if st.cutOwners > 0 {
		r.notice(fmt.Sprintf("%d owner declarations, identities or tools beyond the limit of one agent were left out", st.cutOwners))
	}
	if st.noRemote > 0 {
		r.notice(fmt.Sprintf("%d kagent tools name an MCP server that k8s-custom does not list; their endpoints are unknown", st.noRemote))
	}
	if len(st.podAccounts) > 0 {
		r.notice("the account of an EKS pod identity role is not checked against --account here; it must be in cloud_accounts for its import")
		accts := slices.Sorted(mapKeys(st.podAccounts))
		more := ""
		if len(accts) > 20 {
			more = fmt.Sprintf(" and %d more", len(accts)-20)
			accts = accts[:20]
		}
		r.notice("EKS pod identity roles name the accounts " + strings.Join(accts, ", ") + more)
	}
	if len(r.by[K8sRBAC]) == 0 {
		r.notEvaluated("MS-083", "no k8s-rbac file was given, so the permissions of service accounts are not known")
		r.notEvaluated("MS-085", "no k8s-rbac file was given, so the permissions of service accounts are not known")
		r.notice("service account permissions not examined: no k8s-rbac file was given")
	}
	r.notEvaluated("MS-084", "the files do not say what a server asks of its callers")
	if len(r.by[K8sNetwork]) == 0 {
		r.notEvaluated("MS-090", "no k8s-network file was given, so no Service or Ingress is known")
		r.notice("exposure not examined: no k8s-network file was given")
	}
	if len(r.by[K8sCustom]) == 0 {
		r.notEvaluated("MS-022", "no k8s-custom file was given, so no kagent RemoteMCPServer is known")
		r.notEvaluated("MS-023", "no k8s-custom file was given, so no kagent RemoteMCPServer is known")
	}
	if len(r.by[K8sServiceAccounts]) == 0 {
		r.notice("service account token settings not examined: no k8s-serviceaccounts file was given; a token is read as mounted unless the pod says otherwise")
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
