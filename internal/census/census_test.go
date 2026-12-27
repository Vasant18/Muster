package census

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

var hosts = []string{"a", "b", "c", "d", "e", "f", "g"}

func week(at time.Time, salt string, change map[string]func(*spec)) []Bundle {
	var bs []Bundle
	for _, h := range hosts {
		sp := base()
		if h == "f" {
			sp.extra = true
		}
		if fn, ok := change[h]; ok {
			if fn == nil {
				continue // not collected this time
			}
			fn(&sp)
		}
		bs = append(bs, machine(h, sp, at, salt))
	}
	return bs
}

func schema(t *testing.T, name string) *schemacheck.Schema {
	t.Helper()
	b, err := os.ReadFile("../../docs/architecture/formats/" + name)
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var defOf = map[model.Kind]string{model.KindMcpServer: "mcp"}

func TestSnapshotMatchesSchema(t *testing.T) {
	s := take(t, opts(t0), week(t0, "", nil), nil)
	b, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	census := schema(t, "census.schema.json")
	var recs []json.RawMessage
	_ = json.Unmarshal(doc["records"], &recs)
	if len(recs) == 0 {
		t.Fatal("no records")
	}
	for _, r := range recs {
		k, _ := model.DecodeRecord(r)
		def := defOf[k.RecordKind()]
		if def == "" {
			def = string(k.RecordKind())
		}
		if err := census.ValidateRef(r, "#/$defs/"+def); err != nil {
			t.Errorf("%s: %v", k.RecordID(), err)
		}
	}
	var fs []json.RawMessage
	_ = json.Unmarshal(doc["findings"], &fs)
	for _, f := range fs {
		if err := census.ValidateRef(f, "#/$defs/finding"); err != nil {
			t.Error(err)
		}
	}
	doc["records"], doc["findings"] = json.RawMessage("[]"), json.RawMessage("[]")
	top, _ := json.Marshal(doc)
	if err := schema(t, "snapshot.schema.json").Validate(top); err != nil {
		t.Error(err)
	}
	if got := s.Coverage.Line(); got != "7 hosts collected; the expected number is not set" {
		t.Errorf("coverage line %q", got)
	}
	if got := (Coverage{HostsCollected: 1}).Line(); got != "1 host collected; the expected number is not set" {
		t.Errorf("coverage line for one host %q", got)
	}

	back, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := back.Encode()
	if !bytes.Equal(b, b2) {
		t.Error("a snapshot does not survive a round trip")
	}
}

func TestSnapshotDeterministic(t *testing.T) {
	bs := week(t0, "", nil)
	one, _ := take(t, opts(t0), bs, nil).Encode()
	slices.Reverse(bs)
	two, _ := take(t, opts(t0), bs, nil).Encode()
	if !bytes.Equal(one, two) {
		t.Error("bundle order changed the snapshot")
	}
}

func TestDiffIdentity(t *testing.T) {
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	if d := mustCompare(s1, s1); !d.Empty() {
		t.Errorf("a snapshot differs from itself: %+v", d)
	}
	// A week later every file is collected again unchanged: new bundles,
	// new evidence sources, new collection times. Nothing has changed.
	t1 := t0.Add(7 * 24 * time.Hour)
	s2 := take(t, opts(t1), week(t1, "again", nil), s1)
	if d := mustCompare(s1, s2); !d.Empty() {
		j, _ := json.MarshalIndent(d, "", " ")
		t.Errorf("unchanged fleet gives a diff:\n%s", j)
	}
	// TestRecordHashIgnoresVolatile, at the snapshot level: the hashes match.
	old := s1.index()
	for _, r := range s2.Records {
		if o := old[r.RecordID()]; o == nil || o.Rec().Hash != r.Rec().Hash {
			t.Errorf("%s: hash changed on an unchanged record", r.RecordID())
		}
		if !r.Rec().FirstSeen.Equal(t0) {
			t.Errorf("%s: first seen %v, want the first snapshot", r.RecordID(), r.Rec().FirstSeen)
		}
	}
	for _, f := range s2.Findings {
		if !f.Opened.Equal(t0) {
			t.Errorf("%s: opened %v, want the first snapshot", f.ID, f.Opened)
		}
	}
}

// planted makes one change per host; e is not collected this week.
func planted() map[string]func(*spec) {
	return map[string]func(*spec){
		"a": func(s *spec) { s.mode = "bypassPermissions" },
		"b": func(s *spec) { s.pin = model.PinLatest },
		"c": func(s *spec) { s.skill = sha("notes v2") },
		"d": func(s *spec) { s.extra = true },
		"e": nil,
		"f": func(s *spec) { s.extra = false },
		"g": func(s *spec) { s.pkg = "@exarnple/files-mcp" },
	}
}

func TestDiffPlantedChanges(t *testing.T) {
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	t1 := t0.Add(7 * 24 * time.Hour)
	s2 := take(t, opts(t1), week(t1, "w2", planted()), s1)
	d := mustCompare(s1, s2)

	b, c, dd, f, g := idsOf("b", base()), idsOf("c", base()), idsOf("d", base()), idsOf("f", base()), idsOf("g", base())
	a := idsOf("a", base())
	c2 := idsOf("c", spec{skill: sha("notes v2")})
	g2 := idsOf("g", spec{pkg: "@exarnple/files-mcp"})
	g2.server = model.McpStdioID(tn, "npx", serverArgs("g", spec{pkg: "@exarnple/files-mcp"})...)

	wantAdded := []model.ID{dd.extraAgent, dd.extraCtx, c2.skill, g2.server}
	wantRemoved := []model.ID{f.extraAgent, f.extraCtx, c.skill, g.server}
	wantChanged := map[model.ID][]string{
		a.agent:  {"/modes/permission_mode"},
		b.server: {"/pin"},
		g.ctx:    {"/active_servers", "/servers"},
	}
	// The analysis derives capabilities per context: a planted change may
	// change or add the capabilities of the context it is in, and nothing else.
	touched := []model.ID{a.ctx, b.ctx, c.ctx, g.ctx, dd.extraCtx, f.extraCtx}
	derivedOK := func(id model.ID, rs ...*Snapshot) bool {
		for _, s := range rs {
			if cp, ok := s.index()[id].(*model.Capability); ok && slices.Contains(touched, cp.Context) {
				return true
			}
		}
		return false
	}
	check := func(what string, got []Ref, want []model.ID) {
		for _, w := range want {
			if !slices.ContainsFunc(got, func(r Ref) bool { return r.ID == w }) {
				t.Errorf("%s: planted %s not reported", what, w)
			}
		}
		for _, r := range got {
			if !slices.Contains(want, r.ID) && !derivedOK(r.ID, s1, s2) {
				t.Errorf("%s: spurious %s %s", what, r.Kind, r.ID)
			}
		}
	}
	check("added", d.Added, wantAdded)
	check("removed", d.Removed, wantRemoved)
	for _, ch := range d.Changed {
		want, ok := wantChanged[ch.ID]
		if !ok {
			if !derivedOK(ch.ID, s1, s2) {
				t.Errorf("changed: spurious %s %s %+v", ch.Kind, ch.ID, ch.Fields)
			}
			continue
		}
		var paths []string
		for _, fc := range ch.Fields {
			paths = append(paths, fc.Path)
		}
		if !slices.Equal(paths, want) {
			t.Errorf("changed %s: paths %v, want %v", ch.ID, paths, want)
		}
		delete(wantChanged, ch.ID)
	}
	for id := range wantChanged {
		t.Errorf("changed: planted %s not reported", id)
	}
	for _, ch := range d.Changed {
		if ch.ID == a.agent && string(ch.Fields[0].New) != `"bypassPermissions"` {
			t.Errorf("mode change new value %s", ch.Fields[0].New)
		}
	}

	// Drift: each planted change raises its rule in the newer snapshot.
	for _, w := range []struct {
		rule    string
		subject model.ID
	}{{"MS-110", a.ctx}, {"MS-112", b.server}, {"MS-061", c2.skill}, {"MS-111", g2.server}} {
		if len(findingsOf(s2, w.rule, w.subject)) == 0 {
			t.Errorf("%s on %s not raised", w.rule, w.subject)
		}
		if len(findingsOf(s1, w.rule, "")) != 0 {
			t.Errorf("%s raised in the first snapshot", w.rule)
		}
	}
	// New and closed findings are about planted subjects only.
	subjects := append(append(slices.Clone(wantAdded), wantRemoved...), a.agent, a.ctx, b.server, g.ctx, dd.agent, f.agent)
	idx2 := s2.index()
	for _, r := range d.FindingsNew {
		fd := findByID(s2, r.ID)
		if !slices.Contains(subjects, fd.Subject) && !derivedOK(fd.Subject, s2) {
			t.Errorf("spurious new finding %s %s", fd.Rule, fd.Subject)
		}
	}
	for _, cl := range d.FindingsClosed {
		if !slices.Contains(subjects, cl.Subject) {
			t.Errorf("spurious closed finding %s %s", cl.Rule, cl.Subject)
		}
		if idx2[cl.Subject] == nil && cl.Reason != ClosedSubjectRemoved {
			t.Errorf("closed %s: reason %q, want subject removed", cl.ID, cl.Reason)
		}
	}
	// Host e was not collected: carried forward, so nothing of it changed.
	e := idsOf("e", base())
	for _, id := range []model.ID{e.host, e.agent, e.ctx, e.server, e.skill, e.perm} {
		if idx2[id] == nil {
			t.Errorf("carried record %s missing", id)
		}
	}
	if d.Coverage != nil {
		t.Errorf("coverage changed: %+v", d.Coverage)
	}
	// The weekly order: agents first.
	if len(d.Added) > 0 && d.Added[0].Kind != model.KindAgent {
		t.Errorf("added starts with %s", d.Added[0].Kind)
	}
}

func findByID(s *Snapshot, id model.ID) model.Finding {
	for _, f := range s.Findings {
		if f.ID == id {
			return f
		}
	}
	return model.Finding{}
}

func TestDiffSymmetry(t *testing.T) {
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	t1 := t0.Add(7 * 24 * time.Hour)
	s2 := take(t, opts(t1), week(t1, "w2", planted()), s1)
	fw, bw := mustCompare(s1, s2), mustCompare(s2, s1)
	if !slices.Equal(fw.Added, bw.Removed) || !slices.Equal(fw.Removed, bw.Added) {
		t.Error("swapping old and new does not swap added and removed")
	}
	if len(fw.Changed) != len(bw.Changed) {
		t.Fatal("changed differs in length")
	}
	for i := range fw.Changed {
		a, b := fw.Changed[i], bw.Changed[i]
		if a.ID != b.ID || len(a.Fields) != len(b.Fields) {
			t.Fatalf("changed %d differs", i)
		}
		for j := range a.Fields {
			if a.Fields[j].Path != b.Fields[j].Path || !bytes.Equal(a.Fields[j].Old, b.Fields[j].New) || !bytes.Equal(a.Fields[j].New, b.Fields[j].Old) {
				t.Errorf("%s %s: old and new not swapped", a.ID, a.Fields[j].Path)
			}
		}
	}
	if len(fw.FindingsNew) != len(bw.FindingsClosed) || len(fw.FindingsClosed) != len(bw.FindingsNew) {
		t.Error("new and closed findings do not swap")
	}
}

func TestFieldChangesPointers(t *testing.T) {
	a := &model.Agent{Common: model.Common{ID: "agt_000000000001", Kind: model.KindAgent, Tenant: tn},
		Modes: map[string]model.Text{"a/b": model.T("1"), "x~y": model.T("2"), "gone": model.T("3")}, Contexts: []model.ID{"ctx_000000000001"}}
	b := &model.Agent{Common: model.Common{ID: "agt_000000000001", Kind: model.KindAgent, Tenant: tn},
		Modes: map[string]model.Text{"a/b": model.T("9"), "x~y": model.T("2"), "new": model.T("4")}, Contexts: []model.ID{"ctx_000000000002"}}
	got := FieldChanges(a, b)
	want := []FieldChange{
		{Path: "/contexts", Old: json.RawMessage(`["ctx_000000000001"]`), New: json.RawMessage(`["ctx_000000000002"]`)},
		{Path: "/modes/a~1b", Old: json.RawMessage(`"1"`), New: json.RawMessage(`"9"`)},
		{Path: "/modes/gone", Old: json.RawMessage(`"3"`)},
		{Path: "/modes/new", New: json.RawMessage(`"4"`)},
	}
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if !bytes.Equal(g, w) {
		t.Errorf("got  %s\nwant %s", g, w)
	}
	if len(FieldChanges(a, a)) != 0 {
		t.Error("a record differs from itself")
	}
}

func TestCarryForwardAndStale(t *testing.T) {
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	off := map[string]func(*spec){"e": nil}
	e := idsOf("e", base())

	t29 := t0.Add(29 * 24 * time.Hour)
	s2 := take(t, opts(t29), week(t29, "x", off), s1)
	if s2.Coverage.HostsCollected != 7 || len(s2.Coverage.StaleHosts) != 0 {
		t.Errorf("29 days off: coverage %+v", s2.Coverage)
	}
	if r := s2.index()[e.agent]; r == nil || !r.Rec().LastSeen.Equal(t0) {
		t.Error("a carried record must keep its last_seen")
	}
	if d := mustCompare(s1, s2); len(d.Removed)+len(d.Added)+len(d.Changed) != 0 {
		t.Errorf("a host that was off reads as a change: %+v", d)
	}

	t31 := t0.Add(31 * 24 * time.Hour)
	s3 := take(t, opts(t31), week(t31, "y", off), s2)
	if s3.Coverage.HostsCollected != 6 || !slices.Equal(s3.Coverage.StaleHosts, []model.ID{e.host}) {
		t.Errorf("31 days off: coverage %+v", s3.Coverage)
	}
	if s3.index()[e.agent] != nil {
		t.Error("a stale host's records must leave the analysis")
	}
	d := mustCompare(s2, s3)
	if !slices.ContainsFunc(d.Removed, func(r Ref) bool { return r.ID == e.agent }) || d.Coverage == nil {
		t.Errorf("a stale host's records count as removed: %+v", d)
	}
	// Still listed the week after, and back when it is collected again.
	s4 := take(t, opts(t31.Add(24*time.Hour)), week(t31.Add(24*time.Hour), "z", off), s3)
	if !slices.Equal(s4.Coverage.StaleHosts, []model.ID{e.host}) {
		t.Errorf("stale host dropped from the list: %+v", s4.Coverage)
	}
	s5 := take(t, opts(t31.Add(48*time.Hour)), week(t31.Add(48*time.Hour), "w", nil), s4)
	if len(s5.Coverage.StaleHosts) != 0 || s5.Coverage.HostsCollected != 7 {
		t.Errorf("returning host: %+v", s5.Coverage)
	}
}

// A store keeps every host's last bundle, so a silent host comes back with the
// same old one in every run.
func TestAnOldBundleInTheRunIsStale(t *testing.T) {
	e := idsOf("e", base())
	old := machine("e", base(), t0, "")
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	off := map[string]func(*spec){"e": nil}

	t30 := t0.Add(30 * 24 * time.Hour)
	s2 := take(t, opts(t30), append(week(t30, "x", off), old), s1)
	if len(s2.Coverage.StaleHosts) != 0 || s2.index()[e.agent] == nil {
		t.Errorf("30 days old: coverage %+v", s2.Coverage)
	}

	t31 := t0.Add(31 * 24 * time.Hour)
	for name, prev := range map[string]*Snapshot{"first census": nil, "later": s2} {
		s := take(t, opts(t31), append(week(t31, "y", off), old), prev)
		if s.Coverage.HostsCollected != 6 || !slices.Equal(s.Coverage.StaleHosts, []model.ID{e.host}) {
			t.Errorf("%s: coverage %+v", name, s.Coverage)
		}
		if s.index()[e.agent] != nil {
			t.Errorf("%s: a stale host's records must leave the analysis", name)
		}
		if n := len(s.Inputs); n != 7 {
			t.Errorf("%s: %d inputs, want one per host", name, n)
		}
	}

	o := opts(t0)
	o.Settings.ExpectedHosts = 9
	if got := take(t, o, week(t0, "", nil), nil).Coverage.Line(); got != "7 of 9 expected hosts collected" {
		t.Errorf("coverage line %q", got)
	}
}

func TestMergeSharedRecords(t *testing.T) {
	// A remote server that two bundles both report: same ID, evidence read
	// from different lines.
	srv := func(line int, name string) *model.McpServer {
		return &model.McpServer{Common: model.Common{ID: model.McpRemoteID(tn, model.TransportHTTP, "https", "mcp.example.com", "", "/v1"),
			Kind: model.KindMcpServer, Tenant: tn, Confidence: model.Declared,
			Evidence: []model.Evidence{{Path: model.T("repo/.mcp.json"), Line: line}, {Path: model.T("repo/.mcp.json"), Line: 1}}},
			Transport: model.TransportHTTP, Scheme: "https", RemoteHost: model.T("mcp.example.com"), Name: model.T(name)}
	}
	get := func(s *Snapshot) *model.McpServer { return s.index()[srv(0, "").ID].(*model.McpServer) }
	lines := func(p *model.McpServer) []int {
		var out []int
		for _, e := range p.Evidence {
			out = append(out, e.Line)
		}
		return out
	}

	// Two hosts with the same fields: the fields stay, the evidence is both.
	a := machine("a", base(), t0, "")
	b := machine("b", base(), t0.Add(time.Hour), "")
	a.Records = append(a.Records, srv(7, "files"))
	b.Records = append(b.Records, srv(9, "files"))
	s := take(t, opts(t0.Add(2*time.Hour)), []Bundle{b, a}, nil)
	if got := lines(get(s)); !slices.Equal(got, []int{1, 7, 9}) {
		t.Errorf("evidence lines %v, want sorted and de-duplicated", got)
	}
	if a.Records[len(a.Records)-1].Rec().LastSeen != (time.Time{}) {
		t.Error("Take changed the caller's records")
	}

	// One host reporting twice: its newer reading replaces the older.
	older := machine("a", base(), t0, "")
	newer := machine("a", base(), t0.Add(time.Hour), "n")
	older.Records = append(older.Records, srv(7, "old"))
	newer.Records = append(newer.Records, srv(9, "new"))
	s = take(t, opts(t0.Add(2*time.Hour)), []Bundle{newer, older}, nil)
	if got := get(s).Name.Raw(); got != "new" {
		t.Errorf("merge kept %q, want the newest bundle of the same host", got)
	}
	if got := lines(get(s)); !slices.Equal(got, []int{1, 7, 9}) {
		t.Errorf("evidence lines %v", got)
	}
}

func TestSchemaVersionRefused(t *testing.T) {
	s := take(t, opts(t0), week(t0, "", nil), nil)
	b, _ := s.Encode()
	newer := bytes.Replace(b, []byte(`"muster.snapshot/1.0"`), []byte(`"muster.snapshot/2.0"`), 1)
	if _, err := Decode(newer); !errors.Is(err, model.ErrNewerSchema) {
		t.Errorf("newer snapshot: %v", err)
	}
	minor := bytes.Replace(b, []byte(`"muster.snapshot/1.0"`), []byte(`"muster.snapshot/1.7"`), 1)
	if _, err := Decode(minor); err != nil {
		t.Errorf("newer minor must be read: %v", err)
	}
	other := bytes.Replace(b, []byte(`"muster.snapshot/1.0"`), []byte(`"muster.census/1.0"`), 1)
	if _, err := Decode(other); !errors.Is(err, model.ErrSchema) {
		t.Errorf("other kind: %v", err)
	}
	p := *s
	p.Schema = "muster.snapshot/2.0"
	if _, err := Take(opts(t0), nil, &p); !errors.Is(err, model.ErrNewerSchema) {
		t.Errorf("Take with a newer previous snapshot: %v", err)
	}
	if _, err := ParseAccepted([]byte("schema = \"muster.accepted/2.0\"\n")); !errors.Is(err, model.ErrNewerSchema) {
		t.Errorf("newer accepted.toml: %v", err)
	}
	if _, err := LoadRegistry([]byte("[]"), t0, []byte("schema = \"muster.registry-map/2.0\"\n[map]\n")); !errors.Is(err, model.ErrNewerSchema) {
		t.Errorf("newer registry-map.toml: %v", err)
	}
}

func TestTakeRefusesForeignInput(t *testing.T) {
	b := machine("a", base(), t0, "")
	b.Records[1].Rec().Tenant = "other"
	if _, err := Take(opts(t0), []Bundle{b}, nil); !errors.Is(err, ErrInput) {
		t.Errorf("another tenant's record: %v", err)
	}
	b = machine("a", base(), t0, "")
	b.Records = append(b.Records, &model.Finding{Common: model.Common{ID: "fnd_000000000001", Kind: model.KindFinding, Tenant: tn},
		Rule: "MS-030", State: model.StateAccepted})
	if _, err := Take(opts(t0), []Bundle{b}, nil); !errors.Is(err, ErrInput) {
		t.Errorf("a finding in a bundle: %v", err)
	}
	b = machine("a", base(), t0, "")
	if _, err := Take(opts(t0), []Bundle{b, b}, nil); !errors.Is(err, ErrInput) {
		t.Errorf("the same bundle twice: %v", err)
	}
	s := take(t, opts(t0), []Bundle{machine("a", base(), t0, "")}, nil)
	o := opts(t0)
	o.Tenant = "other"
	if _, err := Take(o, nil, s); !errors.Is(err, ErrInput) {
		t.Errorf("another tenant's previous snapshot: %v", err)
	}
	enc, _ := s.Encode()
	if _, err := Decode(bytes.Replace(enc, []byte(`"tenant": "acme"`), []byte(`"tenant": "other"`), 1)); err == nil || !strings.Contains(err.Error(), "tenant") {
		t.Errorf("records of another tenant inside a snapshot: %v", err)
	}
}

func TestDiffIgnoresVolatileFields(t *testing.T) {
	// The same files collected a week later, with no earlier snapshot to
	// carry first_seen from: every time field and every evidence source
	// differs, and nothing is a change.
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	t1 := t0.Add(7 * 24 * time.Hour)
	s2 := take(t, opts(t1), week(t1, "later", nil), nil)
	if d := mustCompare(s1, s2); !d.Empty() {
		t.Errorf("volatile fields read as changes: %+v", d)
	}
}

func TestIdenticalFilesAreNotAChangedPath(t *testing.T) {
	src := func(path string) *model.Source {
		return &model.Source{Common: model.Common{ID: model.SourceID("acme", "ab"), Kind: model.KindSource, Tenant: "acme"},
			Path: model.T(path), SHA256: "ab"}
	}
	if got := FieldChanges(src("~dana/.claude/settings.json"), src("~sam/.claude/settings.json")); len(got) != 0 {
		t.Errorf("a source is its content, not the path it was found at: %+v", got)
	}
}

func TestFieldChangesMatchListsOfObjectsByID(t *testing.T) {
	var out []FieldChange
	a := []any{map[string]any{"id": "x", "v": "1"}, map[string]any{"id": "y", "v": "2"}}
	b := []any{map[string]any{"id": "y", "v": "2"}, map[string]any{"id": "x", "v": "9"}}
	walkDiff("/items", a, b, &out)
	if len(out) != 1 || out[0].Path != "/items/x/v" || string(out[0].Old) != `"1"` || string(out[0].New) != `"9"` {
		t.Errorf("a reordered list with one change: %+v", out)
	}
	out = nil
	walkDiff("/args", []any{"-y", "pkg"}, []any{"pkg", "-y"}, &out)
	if len(out) != 1 || out[0].Path != "/args" {
		t.Errorf("a list of strings in another order is one change at the list: %+v", out)
	}
}

func TestCarriedNotesKeepFindingsAndStaleHostsKeepNone(t *testing.T) {
	bs := week(t0, "", nil)
	e := idsOf("e", base())
	for i := range bs {
		if bs[i].Host == e.host {
			src := addSource(&bs[i], "/home/sam/.claude.json", "e")
			bs[i].Notes = []model.Note{{Rule: "MS-902", Reason: "too-large", Source: src, Path: model.T("/home/sam/.claude.json")}}
		}
	}
	s1 := take(t, opts(t0), bs, nil)
	if len(findingsOf(s1, "MS-902", "")) != 1 {
		t.Fatalf("want one MS-902, got %d", len(findingsOf(s1, "MS-902", "")))
	}
	off := map[string]func(*spec){"e": nil}
	t10 := t0.Add(10 * 24 * time.Hour)
	s2 := take(t, opts(t10), week(t10, "x", off), s1)
	if len(findingsOf(s2, "MS-902", "")) != 1 {
		t.Error("a carried host's note stopped raising its finding")
	}
	t31 := t0.Add(31 * 24 * time.Hour)
	s3 := take(t, opts(t31), week(t31, "y", off), s2)
	if len(findingsOf(s3, "MS-902", "")) != 0 {
		t.Error("a stale host's note still raises a finding")
	}
	for _, in := range s3.Inputs {
		if in.Host == e.host && (!in.Stale || len(in.Notes) != 0 || len(in.Records) != 0) {
			t.Errorf("a stale input keeps data: %+v", in)
		}
	}
}

func TestTakeRefusesBadHostID(t *testing.T) {
	b := machine("a", base(), t0, "")
	b.Host = model.ID("agt_000000000001")
	if _, err := Take(opts(t0), []Bundle{b}, nil); !errors.Is(err, ErrInput) {
		t.Errorf("a bundle whose host is not a host ID: %v", err)
	}
}

func TestDecodeChecksEachRecordsTenant(t *testing.T) {
	enc, _ := take(t, opts(t0), week(t0, "", nil), nil).Encode()
	var doc map[string]any
	if err := json.Unmarshal(enc, &doc); err != nil {
		t.Fatal(err)
	}
	recs := doc["records"].([]any)
	recs[3].(map[string]any)["tenant"] = "other"
	bad, _ := json.Marshal(doc)
	if _, err := Decode(bad); err == nil || !strings.Contains(err.Error(), "record 3") {
		t.Errorf("one record of another tenant in a snapshot: %v", err)
	}
}

func TestHostileBundleCannotSetDerivedFields(t *testing.T) {
	b := machine("a", base(), t0, "")
	src := addSource(&b, "/home/sam/.claude.json", "a")
	b.Notes = []model.Note{
		{Rule: "MS-001", Reason: "x", Source: src},
		{Rule: "MS-999", Source: src},
	}
	for _, r := range b.Records {
		if a, ok := r.(*model.Agent); ok {
			a.Registry, a.Verdict = model.RegistryKnown, "safe"
		}
	}
	reg := loadReg(t, t0, exportOf(regEntry("other", "active", "")), nil)
	s := take(t, withRegistry(t0, reg), []Bundle{b}, nil)
	if len(findingsOf(s, "MS-001", "")) != 0 || len(findingsOf(s, "MS-999", "")) != 0 {
		t.Error("a bundle's note raised a finding for a rule notes may not raise")
	}
	if a := s.index()[idsOf("a", base()).agent].(*model.Agent); a.Registry != model.RegistryUnknown || a.Verdict == "safe" {
		t.Errorf("an agent record set its own registry status or verdict: %q %q", a.Registry, a.Verdict)
	}
	if len(findingsOf(s, "MS-041", idsOf("a", base()).agent)) != 1 {
		t.Error("the unregistered agent was not reported")
	}
}

func TestDriftStaysOpenUntilTheValueChanges(t *testing.T) {
	drift := func(s *Snapshot) []string {
		var out []string
		for _, f := range s.Findings {
			if slices.Contains([]string{"MS-061", "MS-110", "MS-111", "MS-112"}, f.Rule) {
				out = append(out, f.Rule+" "+string(f.ID)+" "+f.Opened.Format(time.RFC3339))
			}
		}
		slices.Sort(out)
		return out
	}
	t1 := t0.Add(7 * 24 * time.Hour)
	t2, t3 := t1.Add(24*time.Hour), t1.Add(48*time.Hour)
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	s2 := take(t, opts(t1), week(t1, "w2", planted()), s1)
	s3 := take(t, opts(t2), week(t2, "w3", planted()), s2)
	s4 := take(t, opts(t3), week(t3, "w4", planted()), s3)
	if len(drift(s2)) < 4 {
		t.Fatalf("drift findings: %v", drift(s2))
	}
	for i, s := range []*Snapshot{s3, s4} {
		if !slices.Equal(drift(s), drift(s2)) {
			t.Errorf("census %d after the change:\n got %v\nwant %v", i+1, drift(s), drift(s2))
		}
	}
	back := take(t, opts(t3), week(t3, "back", nil), s3)
	for _, f := range drift(back) {
		if slices.Contains(drift(s2), f) {
			t.Errorf("still open after the change was undone: %s", f)
		}
	}
}
