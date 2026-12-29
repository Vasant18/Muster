package cloud

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

type k8sService struct {
	ns, name string
	public   bool
	selector []pair
}

func (r *reader) k8sNetwork(f *fileData, st *k8sState) error {
	return r.k8sEach(f, func(c *cur, it node, lk string) error {
		kind := c.k8sKind(it, lk)
		meta := c.obj(it, "metadata")
		name, ns := c.str(meta, "name"), c.str(meta, "namespace")
		f.element(kind != "")
		switch kind {
		case "":
			r.skip(K8sNetwork)
			return nil
		case "Service", "Ingress":
		default:
			st.other++
			return nil
		}
		if !validK8sName(name) || !validK8sName(ns) {
			r.skip(K8sNetwork)
			return nil
		}
		r.k8sInNamespace(st, kind+"/"+ns+"/"+name, ns)
		spec := c.obj(it, "spec")
		if kind == "Service" {
			svc := &k8sService{ns: ns, name: name, selector: c.strMap(spec, "selector")}
			if v := c.f.get(spec, "type"); v != nil {
				if v.Kind == parse.String && !v.Cut {
					svc.public = v.Value == "LoadBalancer" || v.Value == "NodePort"
				} else {
					c.flag("type")
					svc.public = true
				}
			}
			st.services = append(st.services, svc)
			return nil
		}
		backends := []node{c.obj(spec, "defaultBackend")}
		for _, rule := range c.list(spec, "rules") {
			for _, p := range c.list(c.obj(rule, "http"), "paths") {
				backends = append(backends, c.obj(p, "backend"))
			}
		}
		for _, be := range backends {
			svc := c.str(c.obj(be, "service"), "name")
			if svc == "" {
				svc = c.str(be, "serviceName")
			}
			if validK8sName(svc) {
				st.ingressed[ns+"/"+svc] = true
			}
		}
		return nil
	})
}

// k8sCanon is a label set written one way, whatever order the file had.
func k8sCanon(p []pair) string {
	s := slices.Clone(p)
	slices.SortFunc(s, func(a, b pair) int { return strings.Compare(a.k+"\x00"+a.v, b.k+"\x00"+b.v) })
	var b strings.Builder
	for _, x := range s {
		b.WriteString(x.k + "\x00" + x.v + "\x01")
	}
	return b.String()
}

type k8sLabelSet struct {
	labels  map[string]string
	members []*k8sObj
}

type k8sSelector struct {
	pairs  []pair
	public bool
}

// k8sEndpoints says how each workload can be reached: a Service selects the
// pods of a workload by the labels of its pod template, and a LoadBalancer or
// NodePort Service, or one behind an Ingress, is public. A workload that no
// Service selects gets no row.
func (r *reader) k8sEndpoints(st *k8sState) error {
	if len(r.by[K8sNetwork]) == 0 {
		return nil
	}
	sels := map[string]map[string]*k8sSelector{}
	for _, s := range st.services {
		if len(s.selector) == 0 {
			continue
		}
		m := sels[s.ns]
		if m == nil {
			m = map[string]*k8sSelector{}
			sels[s.ns] = m
		}
		key := k8sCanon(s.selector)
		if m[key] == nil {
			m[key] = &k8sSelector{pairs: s.selector}
		}
		m[key].public = m[key].public || s.public || st.ingressed[s.ns+"/"+s.name]
	}
	sets := map[string]map[string]*k8sLabelSet{}
	for _, o := range st.examined {
		for _, p := range o.pods {
			if !p.identity || sels[o.ns] == nil {
				continue
			}
			m := sets[o.ns]
			if m == nil {
				m = map[string]*k8sLabelSet{}
				sets[o.ns] = m
			}
			key := k8sCanon(p.labels)
			ls := m[key]
			if ls == nil {
				ls = &k8sLabelSet{labels: map[string]string{}}
				for _, l := range p.labels {
					ls.labels[l.k] = l.v
				}
				m[key] = ls
			}
			if n := len(ls.members); n == 0 || ls.members[n-1] != o {
				ls.members = append(ls.members, o)
			}
		}
	}
	selected, public := map[*k8sObj]bool{}, map[*k8sObj]bool{}
	work := 0
	for _, ns := range slices.Sorted(mapKeys(sets)) {
		lkeys := slices.Sorted(mapKeys(sets[ns]))
		for _, sk := range slices.Sorted(mapKeys(sels[ns])) {
			sel := sels[ns][sk]
			for _, lk := range lkeys {
				ls := sets[ns][lk]
				if work += len(sel.pairs); work > maxSelectorWork {
					return &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("Service selectors were compared with labels more than %d times; the limit is %d", maxSelectorWork, maxSelectorWork)}
				}
				if !k8sMatches(sel.pairs, ls.labels) {
					continue
				}
				for _, o := range ls.members {
					selected[o] = true
					public[o] = public[o] || sel.public
				}
			}
		}
	}
	for _, o := range st.examined {
		if !selected[o] {
			continue
		}
		exp := "cluster"
		if public[o] {
			exp = "public"
		}
		r.imp.Rows.Endpoints = append(r.imp.Rows.Endpoints, Endpoint{Where: Where{File: o.file.idx}, Agent: o.key(), Authentication: AuthUnknown, Exposure: exp})
	}
	return nil
}

func k8sMatches(sel []pair, labels map[string]string) bool {
	for _, p := range sel {
		if v, ok := labels[p.k]; !ok || v != p.v {
			return false
		}
	}
	return true
}
