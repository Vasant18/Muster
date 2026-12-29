package cloud

import (
	"slices"
	"strings"
	"unicode"

	"github.com/Vasant18/muster/internal/parse"
)

// k8sPodPaths says where each kind keeps the pod spec it runs.
var k8sPodPaths = map[string][]string{
	"Pod":             {"spec"},
	"Deployment":      {"spec", "template", "spec"},
	"StatefulSet":     {"spec", "template", "spec"},
	"DaemonSet":       {"spec", "template", "spec"},
	"ReplicaSet":      {"spec", "template", "spec"},
	"Job":             {"spec", "template", "spec"},
	"CronJob":         {"spec", "jobTemplate", "spec", "template", "spec"},
	"Sandbox":         {"spec", "podTemplate", "spec"},
	"SandboxTemplate": {"spec", "podTemplate", "spec"},
}

// k8sOwned are the kinds a controller creates. One is examined only when no
// examined object stands for it.
var k8sOwned = map[string]bool{"Pod": true, "Job": true, "ReplicaSet": true}

type k8sOwner struct{ kind, name, uid string }

// k8sPod is what one pod spec says, in memory only.
type k8sPod struct {
	identity   bool // a pod spec, so a service account runs it
	images     []string
	words      []string
	envNames   []string
	vars       []pair
	secretRefs []string
	sa         string
	auto       Tristate
	projected  bool
	privileged bool
	hostNet    Tristate
	labels     []pair
}

type k8sObj struct {
	kind, ns, name string
	file           *fileData
	bad            []string
	uids           map[string]bool
	owners         []k8sOwner
	ownerSet       map[k8sOwner]bool
	tags           []pair
	suspended      bool
	live           bool
	pods           []*k8sPod
	tools          []k8sKTool
	custom         bool
	ids            []k8sObjIdent
	idIdx          map[string]int
}

type k8sObjIdent struct {
	key     string
	mounted Tristate
}

func (o *k8sObj) key() string { return o.ns + "/" + o.kind + "/" + o.name }

// k8sIdent is a service account as the workloads use it.
type k8sIdent struct {
	ns, sa   string
	mounted  bool
	priv     bool
	privFile int
	resolved Tristate
}

// k8sWalk follows object members; a member of another kind ends the walk.
func (c *cur) k8sWalk(n node, path ...string) node {
	for _, k := range path {
		if n = c.obj(n, k); n == nil {
			return nil
		}
	}
	return n
}

// k8sHeader reads what every object has and counts it. ok is false when the
// object has no identifier or is of a kind the file does not hold.
func (r *reader) k8sHeader(f *fileData, st *k8sState, c *cur, it node, listKind string, holds func(string) bool) (kind, ns, name string, meta node, ok bool) {
	kind = c.k8sKind(it, listKind)
	meta = c.obj(it, "metadata")
	name, ns = c.str(meta, "name"), c.str(meta, "namespace")
	if kind == "" || !validK8sName(name) || !validK8sName(ns) {
		f.element(false)
		r.skip(f.file.Kind)
		return
	}
	f.element(true)
	if !holds(kind) {
		st.other++
		return
	}
	r.k8sInNamespace(st, kind+"/"+ns+"/"+name, ns)
	return kind, ns, name, meta, true
}

func (r *reader) k8sWorkloads(f *fileData, st *k8sState) error {
	holds := func(k string) bool { return k8sPodPaths[k] != nil && !k8sSandboxKind(k) }
	return r.k8sEach(f, func(c *cur, it node, lk string) error {
		kind, ns, name, meta, ok := r.k8sHeader(f, st, c, it, lk, holds)
		if ok {
			r.k8sPut(f, st, c, it, meta, kind, ns, name)
		}
		return nil
	})
}

func k8sSandboxKind(k string) bool { return k == "Sandbox" || k == "SandboxTemplate" }

// k8sPut reads one workload and joins it with the object of the same ID.
func (r *reader) k8sPut(f *fileData, st *k8sState, c *cur, it, meta node, kind, ns, name string) {
	o := st.k8sObject(f, kind, ns, name)
	o.custom = k8sSandboxKind(kind)
	o.read(c, meta)
	spec := c.obj(it, "spec")
	suspended := false
	if kind == "CronJob" || kind == "Job" {
		suspended, _ = c.boolean(spec, "suspend")
	}
	if suspended {
		o.suspended = true
	} else {
		o.live = true
	}
	path := k8sPodPaths[kind]
	if ps := c.k8sWalk(it, path...); ps != nil {
		labels := c.strMap(c.k8sWalk(it, k8sMetaPath(path)...), "labels")
		o.pods = append(o.pods, r.k8sPodSpec(st, c, ps, labels))
	}
	o.bad = f.mergeBad(o.bad, c.bad)
}

// k8sMetaPath is the path of the metadata that sits beside a pod spec.
func k8sMetaPath(specPath []string) []string {
	if len(specPath) == 1 {
		return []string{"metadata"}
	}
	return append(slices.Clone(specPath[:len(specPath)-1]), "metadata")
}

func (st *k8sState) k8sObject(f *fileData, kind, ns, name string) *k8sObj {
	k := ns + "/" + kind + "/" + name
	o := st.objs[k]
	if o == nil {
		o = &k8sObj{kind: kind, ns: ns, name: name, file: f}
		st.objs[k] = o
	}
	return o
}

// read joins what the metadata of one copy of an object says.
func (o *k8sObj) read(c *cur, meta node) {
	if uid := c.str(meta, "uid"); uid != "" {
		if o.uids == nil {
			o.uids = map[string]bool{}
		}
		o.uids[uid] = true
	}
	o.addOwners(c, meta)
	o.tags = append(o.tags, c.k8sTags(meta)...)
}

func (o *k8sObj) addOwners(c *cur, meta node) {
	for _, ref := range c.list(meta, "ownerReferences") {
		ow := k8sOwner{kind: c.str(ref, "kind"), name: c.str(ref, "name"), uid: c.str(ref, "uid")}
		if ow.kind == "" || !validK8sName(ow.name) {
			c.flag("ownerReferences")
			continue
		}
		if o.ownerSet == nil {
			o.ownerSet = map[k8sOwner]bool{}
		}
		if !o.ownerSet[ow] {
			o.ownerSet[ow] = true
			o.owners = append(o.owners, ow)
		}
	}
}

func (r *reader) k8sPodSpec(st *k8sState, c *cur, spec node, labels []pair) *k8sPod {
	p := &k8sPod{identity: true, labels: labels, auto: Unknown}
	for _, key := range []string{"containers", "initContainers"} {
		for _, ct := range c.list(spec, key) {
			st.container(c, ct, p)
		}
	}
	p.sa = c.str(spec, "serviceAccountName")
	if p.sa == "" {
		p.sa = c.str(spec, "serviceAccount")
	}
	if p.sa != "" && !validK8sName(p.sa) {
		c.flag("serviceAccountName")
		p.sa = ""
	}
	if v, set := c.boolean(spec, "automountServiceAccountToken"); set {
		p.auto = No
		if v {
			p.auto = Yes
		}
	}
	switch v, set := c.boolean(spec, "hostNetwork"); {
	case set && v:
		p.hostNet = Yes
	case set, c.f.get(spec, "hostNetwork") == nil:
		p.hostNet = No
	default:
		p.hostNet = Unknown
	}
	for _, v := range c.list(spec, "volumes") {
		c.str(v, "name")
		if s := c.obj(v, "secret"); s != nil {
			p.secretRefs = append(p.secretRefs, c.str(s, "secretName"))
		}
		for _, src := range c.list(c.obj(v, "projected"), "sources") {
			if s := c.obj(src, "secret"); s != nil {
				p.secretRefs = append(p.secretRefs, c.str(s, "name"))
			}
			if c.f.get(src, "serviceAccountToken") != nil {
				p.projected = true
			}
		}
	}
	return p
}

// container reads one container: images, the words that can show a
// framework, environment names and the Secrets it refers to. Environment
// values are kept in memory for the secret check and never stored.
func (st *k8sState) container(c *cur, ct node, p *k8sPod) {
	c.str(ct, "name")
	if img := c.str(ct, "image"); img != "" {
		p.images = append(p.images, img)
		st.words(p, img)
	}
	for _, key := range []string{"command", "args"} {
		for _, s := range c.strs(ct, key) {
			st.words(p, s)
		}
	}
	p.envList(c, c.list(ct, "env"))
	for _, e := range c.list(ct, "envFrom") {
		if s := c.obj(e, "secretRef"); s != nil {
			p.secretRefs = append(p.secretRefs, c.str(s, "name"))
		}
		c.f.get(e, "configMapRef")
		c.str(e, "prefix")
	}
	if v := c.f.get(c.obj(ct, "securityContext"), "privileged"); v != nil {
		if v.Kind == parse.Bool {
			p.privileged = p.privileged || v.Value == "true"
		} else {
			c.flag("privileged")
			p.privileged = true
		}
	}
}

func (p *k8sPod) envList(c *cur, env []node) {
	for _, e := range env {
		name, val := c.str(e, "name"), c.str(e, "value")
		if vf := c.obj(e, "valueFrom"); vf != nil {
			if s := c.obj(vf, "secretKeyRef"); s != nil {
				p.secretRefs = append(p.secretRefs, c.str(s, "name"))
				c.str(s, "key")
			}
			c.f.get(vf, "configMapKeyRef")
			c.f.get(vf, "fieldRef")
			c.f.get(vf, "resourceFieldRef")
		}
		if name == "" {
			c.flag("env")
			continue
		}
		p.envNames = append(p.envNames, name)
		p.vars = append(p.vars, pair{name, val})
	}
}

// words keeps the tokens of a command, argument or image name that are a
// framework's command word. Nothing else of the text is kept.
func (st *k8sState) words(p *k8sPod, s string) {
	if len(st.sigWords) == 0 {
		return
	}
	k8sTokens(s, func(w string) {
		if w = strings.ToLower(w); st.sigWords[w] {
			p.words = upsert(p.words, w)
		}
	})
}

// k8sTokens splits text on anything that is not part of a name, and each piece
// again on anything that is not a letter or digit, so that a path, an option
// value and an image name all give their words.
func k8sTokens(s string, yield func(string)) {
	name := func(r rune) bool {
		return !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.')
	}
	alnum := func(r rune) bool { return !(unicode.IsLetter(r) || unicode.IsDigit(r)) }
	for _, seg := range strings.FieldsFunc(s, name) {
		yield(seg)
		if parts := strings.FieldsFunc(seg, alnum); len(parts) > 1 || (len(parts) == 1 && parts[0] != seg) {
			for _, w := range parts {
				yield(w)
			}
		}
	}
}

// k8sSkipped returns the objects that an examined object stands for: a Pod,
// Job or ReplicaSet whose owner chain leads, inside the export, to an object
// that is examined. An owner that is not in the export, or an owner reference
// loop that leads nowhere, skips nothing.
func (st *k8sState) k8sSkipped() map[string]bool {
	children := map[string][]string{}
	roots := map[string]bool{}
	for k, o := range st.objs {
		linked := false
		if k8sOwned[o.kind] {
			for _, ow := range o.owners {
				if own := st.objs[o.ns+"/"+ow.kind+"/"+ow.name]; own != nil && (ow.uid == "" || len(own.uids) == 0 || own.uids[ow.uid]) {
					children[own.key()] = append(children[own.key()], k)
					linked = true
				}
			}
		}
		if !linked {
			roots[k] = true
		}
	}
	skipped := map[string]bool{}
	seen := map[string]bool{}
	queue := slices.Sorted(mapKeys(roots))
	for _, k := range queue {
		seen[k] = true
	}
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		for _, ch := range children[k] {
			if seen[ch] {
				continue
			}
			seen[ch] = true
			skipped[ch] = true
			queue = append(queue, ch)
		}
	}
	return skipped
}

// k8sExamine picks the objects that become agents and finds the service
// accounts they run as.
func (r *reader) k8sExamine(st *k8sState) map[string]*k8sIdent {
	skipped := st.k8sSkipped()
	idents := map[string]*k8sIdent{}
	saGiven := len(r.by[K8sServiceAccounts]) > 0
	for _, k := range slices.Sorted(mapKeys(st.objs)) {
		if skipped[k] {
			continue
		}
		o := st.objs[k]
		st.examined = append(st.examined, o)
		for _, p := range o.pods {
			if !p.identity {
				continue
			}
			sa := p.sa
			if sa == "" {
				sa = "default"
			}
			key := o.ns + "/" + sa
			m := st.mounted(p, o.ns, sa, saGiven)
			if i, ok := o.idIdx[key]; ok {
				if mountRank(m) > mountRank(o.ids[i].mounted) {
					o.ids[i].mounted = m
				}
			} else {
				if o.idIdx == nil {
					o.idIdx = map[string]int{}
				}
				o.idIdx[key] = len(o.ids)
				o.ids = append(o.ids, k8sObjIdent{key, m})
			}
			id := idents[key]
			if id == nil {
				id = &k8sIdent{ns: o.ns, sa: sa}
				idents[key] = id
			}
			id.mounted = id.mounted || m != No
			if p.privileged && !id.priv {
				id.priv, id.privFile = true, o.file.idx
			}
		}
	}
	return idents
}

// mounted says whether the pod has the token of its service account. The pod
// setting wins over the account's. A token that is not known to be off is read
// as mounted.
func (st *k8sState) mounted(p *k8sPod, ns, sa string, saGiven bool) Tristate {
	switch {
	case p.projected, p.auto == Yes:
		return Yes
	case p.auto == No:
		return No
	}
	acct := st.sas[ns+"/"+sa]
	switch {
	case !saGiven || acct == nil:
		return Unknown
	case acct.mount == No:
		return No
	}
	return Yes
}

// k8sFinishAgents writes the agent rows, their secrets and their tools.
func (r *reader) k8sFinishAgents(st *k8sState, idents map[string]*k8sIdent) {
	rows := &r.imp.Rows
	for _, o := range st.examined {
		a := Agent{Where: Where{File: o.file.idx, Unreadable: o.bad}, Resource: o.key(), Type: TypeWorkload, Name: o.name, Location: o.ns,
			State: StateEnabled, WorkloadKind: o.kind, Namespace: o.ns}
		if o.custom {
			a.Type = TypeCustomAgent
		}
		if o.suspended && !o.live {
			a.State = StateDisabled
		}
		var words []string
		var pairs []pair
		for _, p := range o.pods {
			a.Images = append(a.Images, p.images...)
			words = append(words, p.words...)
			a.EnvNames = append(a.EnvNames, p.envNames...)
			a.SecretRefs = append(a.SecretRefs, p.secretRefs...)
			pairs = append(pairs, p.vars...)
			if p.identity {
				a.HostNetwork = mergeHostNet(a.HostNetwork, p.hostNet)
			}
		}
		before := len(rows.Secrets)
		r.envSecrets(o.file, a.Resource, pairs)
		kept := rows.Secrets[:before]
		for _, s := range rows.Secrets[before:] {
			if k := s.Agent + "\x00" + s.KeyName + "\x00" + s.Fingerprint; !st.secretSeen[k] {
				st.secretSeen[k] = true
				kept = append(kept, s)
			}
		}
		rows.Secrets = kept
		a.Images, a.EnvNames, a.SecretRefs = st.capList(dedupe(a.Images)), st.capList(dedupe(a.EnvNames)), st.capList(dedupe(a.SecretRefs))
		if r.opt.Catalog != nil {
			a.Signals = dedupe(r.opt.Catalog.CloudSignalsIn(words, a.EnvNames))
		}
		a.Identities = st.identities(r, o, idents)
		a.OwnerTags = st.ownerTagsOf(o)
		a.Repo = repoTag(o.tags)
		if a.Repo == "" {
			a.Repo = st.nsRepo[o.ns]
		}
		rows.Agents = append(rows.Agents, a)
		r.k8sTools(st, o)
	}
}

// ownerTagsOf lists the owner declarations of a workload and then of its
// namespace, at most the hundred that one agent holds.
func (st *k8sState) ownerTagsOf(o *k8sObj) []OwnerTag {
	var out []OwnerTag
	seen := map[OwnerTag]bool{}
	for _, list := range [][]OwnerTag{ownerTags(o.tags, "resource"), st.nsTags[o.ns]} {
		for _, t := range list {
			if seen[t] {
				continue
			}
			seen[t] = true
			if len(out) >= 100 {
				st.cutOwners++
				continue
			}
			out = append(out, t)
		}
	}
	return out
}

func (st *k8sState) capList(in []string) []string {
	if len(in) > MaxRows {
		st.cutLists += len(in) - MaxRows
		return in[:MaxRows]
	}
	return in
}

// mergeHostNet joins the host network settings of the pods of one workload:
// any pod on the host network makes the workload so.
func mergeHostNet(a, b Tristate) Tristate {
	switch {
	case a == Yes || b == Yes:
		return Yes
	case a == "":
		return b
	case a == Unknown || b == Unknown:
		return Unknown
	}
	return a
}

// identities lists the service accounts a workload runs as, and the cloud
// identities those accounts and EKS Pod Identity give them.
func (st *k8sState) identities(r *reader, o *k8sObj, idents map[string]*k8sIdent) []Identity {
	var out, cloud []Identity
	seen := map[string]bool{}
	for _, oi := range o.ids {
		id := idents[oi.key]
		out = append(out, Identity{ID: oi.key, How: HowRole, Resolved: id.resolved, Mounted: oi.mounted})
		var ids []string
		if sa := st.sas[oi.key]; sa != nil {
			ids = append(ids, sa.cloud...)
		}
		ids = append(ids, st.podIDs[oi.key]...)
		for _, cid := range ids {
			if !seen[cid] {
				seen[cid] = true
				cloud = append(cloud, Identity{ID: cid, How: HowWorkload, Resolved: Unknown})
			}
		}
	}
	out = append(out, cloud...)
	if len(out) > 1000 {
		st.cutOwners += len(out) - 1000
		out = out[:1000]
	}
	return out
}
