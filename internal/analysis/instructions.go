package analysis

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// InstructionFile is what one host or repository had at one instruction path.
type InstructionFile struct {
	Collector string     `json:"collector"`
	Path      model.Text `json:"path"`
	Digests   []string   `json:"digests"`
}

type instructionKey struct{ collector, path string }

// InstructionFiles lists the instruction files among one host's records. A
// source that stands for files of several paths counts at each of them.
func InstructionFiles(records []model.Record) []InstructionFile {
	at := map[instructionKey][]string{}
	for _, r := range records {
		s, ok := r.(*model.Source)
		if !ok || !instructionSource(s) || s.SHA256 == "" {
			continue
		}
		paths := []string{s.Path.Raw()}
		for _, e := range s.Evidence {
			paths = append(paths, e.Path.Raw())
		}
		for _, p := range paths {
			k := instructionKey{s.Collector, p}
			if p != "" && !slices.Contains(at[k], s.SHA256) {
				at[k] = append(at[k], s.SHA256)
			}
		}
	}
	keys := slices.SortedFunc(maps.Keys(at), func(a, b instructionKey) int {
		return cmp.Or(cmp.Compare(a.collector, b.collector), cmp.Compare(a.path, b.path))
	})
	var out []InstructionFile
	for _, k := range keys {
		slices.Sort(at[k])
		out = append(out, InstructionFile{Collector: k.collector, Path: model.T(k.path), Digests: at[k]})
	}
	return out
}

func instructionSource(s *model.Source) bool {
	return strings.HasSuffix(s.Collector, "instructions") || strings.HasSuffix(s.Collector, "/rules") || s.Format == "instructions"
}

// byHost is the given listing or, when the caller has none, the records as one
// host's.
func byHost(given map[model.ID][]InstructionFile, sources []*model.Source) map[model.ID][]InstructionFile {
	if given != nil {
		return given
	}
	records := make([]model.Record, len(sources))
	for i, s := range sources {
		records[i] = s
	}
	return map[model.ID][]InstructionFile{"": InstructionFiles(records)}
}

// driftInstructions: a path of a host or repository holds a text it did not
// hold before. Paths are compared, never records: files of the same content
// share one record.
func (w *world) driftInstructions(prev *world) {
	now, then := byHost(w.in.Instructions, w.sources), byHost(w.in.PreviousInstructions, prev.sources)
	current, earlier := map[string]*model.Source{}, map[string]*model.Source{}
	for _, s := range w.sources {
		current[s.SHA256] = s
	}
	for _, s := range prev.sources {
		earlier[s.SHA256] = s
	}
	for _, host := range slices.Sorted(maps.Keys(now)) {
		before := map[instructionKey][]string{}
		for _, f := range then[host] {
			k := instructionKey{f.Collector, f.Path.Raw()}
			before[k] = append(before[k], f.Digests...)
		}
		for _, f := range now[host] {
			old := before[instructionKey{f.Collector, f.Path.Raw()}]
			for _, d := range f.Digests {
				s := current[d]
				if s == nil || slices.Contains(old, d) {
					continue
				}
				for _, o := range old {
					var ev []model.Evidence
					if p := earlier[o]; p != nil {
						ev = append(ev, p.Evidence...)
					}
					w.emit("MS-061", s.ID, model.Medium, "", "instruction file "+f.Path.Raw()+" changed: digest "+short(o)+" became "+short(d),
						append(ev, s.Evidence...), o, d)
				}
			}
		}
	}
}
