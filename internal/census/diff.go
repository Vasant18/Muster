package census

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// Diff is what changed between two snapshots.
type Diff struct {
	Added          []Ref           `json:"added"`
	Removed        []Ref           `json:"removed"`
	Changed        []Change        `json:"changed"`
	FindingsNew    []Ref           `json:"findings_new"`
	FindingsClosed []Closed        `json:"findings_closed"`
	Unread         []Ref           `json:"unread,omitempty"`          // gone, but their place was not fully read
	FindingsUnread []Unread        `json:"findings_unread,omitempty"` // not closed, for the same reason
	Coverage       *CoverageChange `json:"coverage,omitempty"`
}

// Ref names a record.
type Ref struct {
	ID   model.ID   `json:"id"`
	Kind model.Kind `json:"kind"`
}

// Change is one record that exists in both snapshots with different fields.
type Change struct {
	ID     model.ID      `json:"id"`
	Kind   model.Kind    `json:"kind"`
	Fields []FieldChange `json:"fields"`
}

// FieldChange is one leaf that differs. Path is a JSON Pointer into the
// record; Old or New is empty when the leaf is absent on that side.
type FieldChange struct {
	Path string          `json:"path"`
	Old  json.RawMessage `json:"old,omitempty"`
	New  json.RawMessage `json:"new,omitempty"`
}

// Closed is a finding open in the old snapshot and not open in the new one.
type Closed struct {
	ID      model.ID `json:"id"`
	Rule    string   `json:"rule"`
	Subject model.ID `json:"subject"`
	Reason  string   `json:"reason"` // fixed, accepted or subject removed
}

// Unread is a finding open in the old snapshot that the new one does not have
// because the place it was found in was not fully read.
type Unread struct {
	ID      model.ID `json:"id"`
	Rule    string   `json:"rule"`
	Subject model.ID `json:"subject"`
}

// Reasons a finding closed.
const (
	ClosedFixed          = "fixed"
	ClosedAccepted       = "accepted"
	ClosedSubjectRemoved = "subject removed"
)

// CoverageChange is set when coverage differs.
type CoverageChange struct {
	Old Coverage `json:"old"`
	New Coverage `json:"new"`
}

// Empty reports whether nothing changed.
func (d *Diff) Empty() bool {
	return len(d.Added)+len(d.Removed)+len(d.Changed)+len(d.FindingsNew)+len(d.FindingsClosed)+len(d.Unread)+len(d.FindingsUnread) == 0 && d.Coverage == nil
}

// ignored are fields a diff never reports: the volatile ones, the hash, the
// evidence (where a fact was read, not the fact) and what the analysis
// derives from the other fields, which shows as findings instead.
var ignored = map[string]bool{"hash": true, "first_seen": true, "last_seen": true, "collected_at": true,
	"seen_running": true, "evidence": true}

var derived = map[model.Kind][]string{
	model.KindAgent:   {"score", "verdict"},
	model.KindContext: {"legs", "verdict"},
	// A source is identified by its content; identical files share one.
	model.KindSource: {"path"},
}

// weekly is the order the weekly report reads changes in: agents, servers,
// modes and permissions, then skills and instruction files.
var weekly = map[model.Kind]int{model.KindAgent: 0, model.KindMcpServer: 1, model.KindContext: 2, model.KindPermission: 3,
	model.KindHook: 4, model.KindCredential: 5, model.KindCapability: 6, model.KindSkill: 7, model.KindSource: 8,
	model.KindOwner: 9, model.KindHost: 10, model.KindLocation: 11, model.KindOrg: 12}

func refOrder(a, b Ref) int {
	return cmp.Or(cmp.Compare(weekly[a.Kind], weekly[b.Kind]), cmp.Compare(a.ID, b.ID))
}

// Compare lists what changed from old to new. A host carried forward is not
// a change; a stale host's records are removed. What a limit kept from being
// read is neither removed nor closed. It refuses snapshots of two
// tenants, so a caller that mixes them up gets an error and not a diff of one
// customer against another.
func Compare(old, new *Snapshot) (Diff, error) {
	if old == nil || new == nil || old.Tenant != new.Tenant {
		return Diff{}, fmt.Errorf("%w: the snapshots belong to different tenants", ErrInput)
	}
	return compare(old, new), nil
}

func compare(old, new *Snapshot) Diff {
	d := Diff{Added: []Ref{}, Removed: []Ref{}, Changed: []Change{}, FindingsNew: []Ref{}, FindingsClosed: []Closed{}}
	oi, ni := old.index(), new.index()
	places := newUnseen(old, new, oi, ni)
	for id, r := range ni {
		if _, ok := oi[id]; !ok {
			d.Added = append(d.Added, Ref{id, r.RecordKind()})
		}
	}
	for id, r := range oi {
		n, ok := ni[id]
		if !ok {
			if places.record(r) {
				d.Unread = append(d.Unread, Ref{id, r.RecordKind()})
			} else {
				d.Removed = append(d.Removed, Ref{id, r.RecordKind()})
			}
			continue
		}
		if fs := FieldChanges(r, n); len(fs) > 0 {
			d.Changed = append(d.Changed, Change{ID: id, Kind: r.RecordKind(), Fields: fs})
		}
	}
	slices.SortFunc(d.Added, refOrder)
	slices.SortFunc(d.Removed, refOrder)
	slices.SortFunc(d.Unread, refOrder)
	slices.SortFunc(d.Changed, func(a, b Change) int { return refOrder(Ref{a.ID, a.Kind}, Ref{b.ID, b.Kind}) })

	open := func(s *Snapshot) map[model.ID]model.Finding {
		m := map[model.ID]model.Finding{}
		for _, f := range s.Findings {
			if f.State == model.StateOpen || f.State == "" {
				m[f.ID] = f
			}
		}
		return m
	}
	oo, no := open(old), open(new)
	newAll := map[model.ID]model.Finding{}
	for _, f := range new.Findings {
		newAll[f.ID] = f
	}
	for _, f := range new.Findings {
		if _, ok := no[f.ID]; ok {
			if _, was := oo[f.ID]; !was {
				d.FindingsNew = append(d.FindingsNew, Ref{f.ID, model.KindFinding})
			}
		}
	}
	for _, f := range old.Findings {
		if _, ok := oo[f.ID]; !ok {
			continue
		}
		if _, still := no[f.ID]; still {
			continue
		}
		reason := ClosedFixed
		switch {
		case newAll[f.ID].State == model.StateAccepted:
			reason = ClosedAccepted
		case ni[f.Subject] == nil && (oi[f.Subject] != nil || !f.Subject.Valid()):
			reason = ClosedSubjectRemoved
		}
		if _, ok := newAll[f.ID]; !ok && places.finding(f, ni[f.Subject] == nil) {
			d.FindingsUnread = append(d.FindingsUnread, Unread{ID: f.ID, Rule: f.Rule, Subject: f.Subject})
			continue
		}
		d.FindingsClosed = append(d.FindingsClosed, Closed{ID: f.ID, Rule: f.Rule, Subject: f.Subject, Reason: reason})
	}
	slices.SortFunc(d.FindingsNew, refOrder)
	slices.SortFunc(d.FindingsUnread, func(a, b Unread) int { return cmp.Or(cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.ID, b.ID)) })
	slices.SortFunc(d.FindingsClosed, func(a, b Closed) int { return cmp.Or(cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.ID, b.ID)) })

	if !equalCoverage(old.Coverage, new.Coverage) {
		d.Coverage = &CoverageChange{Old: old.Coverage, New: new.Coverage}
	}
	return d
}

func equalCoverage(a, b Coverage) bool {
	ea, _ := json.Marshal(a)
	eb, _ := json.Marshal(b)
	return bytes.Equal(ea, eb)
}

// FieldChanges lists the leaves that differ between two versions of a
// record, by JSON Pointer. Lists of objects are matched by their "id"; other
// lists, such as lists of strings, compare by value as one leaf.
func FieldChanges(old, new model.Record) []FieldChange {
	a, b := tree(old), tree(new)
	if a == nil || b == nil {
		return nil
	}
	for _, k := range derived[old.RecordKind()] {
		delete(a, k)
		delete(b, k)
	}
	var out []FieldChange
	walkDiff("", a, b, &out)
	slices.SortFunc(out, func(x, y FieldChange) int { return cmp.Compare(x.Path, y.Path) })
	return out
}

func tree(r model.Record) map[string]any {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil {
		return nil
	}
	for k := range ignored {
		delete(m, k)
	}
	return m
}

func walkDiff(path string, a, b any, out *[]FieldChange) {
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		keys := slices.Collect(maps.Keys(am))
		for k := range bm {
			if _, ok := am[k]; !ok {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for _, k := range keys {
			walkDiff(path+"/"+escape(k), am[k], bm[k], out)
		}
		return
	}
	al, aok := a.([]any)
	bl, bok := b.([]any)
	if aok && bok {
		if ak, bk := keyed(al), keyed(bl); ak != nil && bk != nil {
			walkDiff(path, ak, bk, out)
			return
		}
	}
	// Scalars and lists of strings compare by value; order counts, since a
	// server's arguments in another order are another command.
	if !equal(a, b) {
		*out = append(*out, FieldChange{Path: path, Old: enc(a), New: enc(b)})
	}
}

// keyed turns a list of objects that all have a unique string "id" into a
// map by that id, or returns nil.
func keyed(l []any) map[string]any {
	m := make(map[string]any, len(l))
	for _, x := range l {
		o, ok := x.(map[string]any)
		if !ok {
			return nil
		}
		id, ok := o["id"].(string)
		if !ok {
			return nil
		}
		if _, dup := m[id]; dup {
			return nil
		}
		m[id] = o
	}
	return m
}

func equal(a, b any) bool { return bytes.Equal(enc(a), enc(b)) }

func enc(v any) json.RawMessage {
	if v == nil {
		return nil
	}
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	if e.Encode(v) != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func escape(tok string) string {
	return strings.NewReplacer("~", "~0", "/", "~1").Replace(tok)
}
