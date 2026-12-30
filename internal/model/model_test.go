package model

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

func TestIDsStableAcrossRuns(t *testing.T) {
	sum := sha256.Sum256([]byte("acme\x00agent\x00hst_000000000000\x00claude-code\x00alice\x00user"))
	want := ID("agt_" + hex.EncodeToString(sum[:])[:12])
	for range 3 {
		if got := AgentID("acme", "hst_000000000000", "claude-code", "alice", "user"); got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	}
	a, b := samples(), samples()
	for i := range a {
		if a[i].RecordID() != b[i].RecordID() {
			t.Fatalf("%s: ID changed between runs", a[i].RecordKind())
		}
	}
}

func TestIDsIgnoreVolatileFields(t *testing.T) {
	loc := samples()[11].(*Location)
	id := LocationID(tenant, loc.Host, CanonicalPath("/Users/alice/.claude.json", "/Users/alice", "alice"))
	if id != loc.ID {
		t.Fatalf("location ID does not come from host and canonical path")
	}
	h1, _ := RecordHash(loc)
	loc.MTime = loc.MTime.Add(time.Hour)
	loc.LastSeen = loc.LastSeen.Add(time.Hour)
	if LocationID(tenant, loc.Host, "~alice/.claude.json") != id {
		t.Fatal("ID changed")
	}
	if h2, _ := RecordHash(loc); h1 == h2 {
		t.Fatal("mtime is not volatile for the hash: it is a real change of the file")
	}
	host := samples()[1].(*Host)
	h1, _ = RecordHash(host)
	host.CollectedAt = host.CollectedAt.Add(time.Hour)
	if h2, _ := RecordHash(host); h1 != h2 {
		t.Fatal("collected_at changed the hash")
	}
}

func TestIDsDifferPerTenant(t *testing.T) {
	if OwnerID("acme", "alice@example.com") == OwnerID("globex", "alice@example.com") {
		t.Fatal("same ID in two tenants")
	}
	if OwnerID("acme", "Alice@Example.com") != OwnerID("acme", "alice@example.com") {
		t.Fatal("owner principal is not lowercased")
	}
}

func TestIDsHostileLocatorParts(t *testing.T) {
	pairs := [][2][]string{
		{{"a\x00b"}, {"a", "b"}},
		{{`a\0b`}, {"a\x00b"}},
		{{`a\`, "b"}, {`a\\b`}},
	}
	for _, p := range pairs {
		if NewID(tenant, KindMcpServer, p[0]...) == NewID(tenant, KindMcpServer, p[1]...) {
			t.Errorf("locators %q and %q collide", p[0], p[1])
		}
	}
	if FindingID(tenant, "MS-001", "agt_000000000000", []ID{"cap_000000000002", "cap_000000000001"}) !=
		FindingID(tenant, "MS-001", "agt_000000000000", []ID{"cap_000000000001", "cap_000000000002"}) {
		t.Error("finding ID depends on evidence order")
	}
}

func TestIDKindAndValid(t *testing.T) {
	for _, k := range Kinds {
		id := NewID(tenant, k, "x")
		if !id.Valid() || id.Kind() != k {
			t.Errorf("%s: %s kind %s", k, id, id.Kind())
		}
	}
	for _, bad := range []ID{"", "agt_", "agt_0123456789AB", "xyz_0123456789ab", "agt_0123456789abc", "agt_0123456789ab\n"} {
		if bad.Valid() {
			t.Errorf("%q is valid", bad)
		}
	}
	mustPanic(t, func() { NewID("Acme", KindOrg) })
	mustPanic(t, func() { NewID("acme", Kind("mcp")) })
}

func mustPanic(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Error("no panic")
		}
	}()
	f()
}

func TestHostLocator(t *testing.T) {
	key := []byte("collection-key")
	if HostLocator(key, "Alice-MBP", true) != HostLocator(key, "alice-mbp", true) {
		t.Error("hostname not lowercased")
	}
	if HostLocator(key, "ABC", false) == HostLocator(key, "abc", false) {
		t.Error("machine ID must be taken as is")
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("abc"))
	if HostLocator(key, "abc", false) == hex.EncodeToString(m.Sum(nil)) {
		t.Error("host locator equals a plain HMAC of the same key: no domain separation")
	}
	if HostLocator([]byte("other"), "abc", false) == HostLocator(key, "abc", false) {
		t.Error("key not used")
	}
}

func TestCanonicalPath(t *testing.T) {
	cases := []struct{ p, home, user, want string }{
		{"/Users/alice/.claude.json", "/Users/alice", "alice", "~alice/.claude.json"},
		{"/Users/alice/", "/Users/alice/", "alice", "~alice"},
		{"/Users/alicebob/x", "/Users/alice", "alice", "/Users/alicebob/x"},
		{`C:\Users\Bob\.codex\config.toml`, `C:\Users\Bob`, "bob", "~bob/.codex/config.toml"},
		{`D:\work\`, "", "", "d:/work"},
		{`c:\`, "", "", "c:/"},
		{"/etc/../etc/claude-code/managed-settings.json", "/home/a", "a", "/etc/../etc/claude-code/managed-settings.json"},
		{"/", "", "", "/"},
	}
	for _, c := range cases {
		if got := CanonicalPath(c.p, c.home, c.user); got != c.want {
			t.Errorf("CanonicalPath(%q) = %q, want %q", c.p, got, c.want)
		}
	}
}

func TestTextHostileNeverPrinted(t *testing.T) {
	secret := "ghp_" + strings.Repeat("X", 36)
	tx := T(secret)
	a := &Agent{Name: tx, OSUser: tx, Modes: map[string]Text{"m": tx}}
	outs := []string{
		fmt.Sprint(tx), fmt.Sprintf("%s %v %q %x %X %+v %#v %d", tx, tx, tx, tx, tx, tx, tx, tx),
		fmt.Sprintf("%v %+v", *a, a), fmt.Errorf("bad %v", tx).Error(),
		fmt.Sprint([]Text{tx}), fmt.Sprintf("%v", Evidence{Path: tx, Pointer: tx}),
	}
	for _, o := range outs {
		if strings.Contains(o, "ghp_") || strings.Contains(o, "XXXX") || strings.Contains(o, "5858") {
			t.Fatalf("Text content leaked through fmt: %s", o)
		}
	}
	if fmt.Sprint(tx) != "model.Text(len=40)" {
		t.Fatalf("placeholder: %s", fmt.Sprint(tx))
	}
	if _, ok := any(tx).(fmt.Stringer); ok {
		t.Fatal("Text must not have a String method")
	}
}

func TestSeverity(t *testing.T) {
	for s := Info; s <= Critical; s++ {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		var back Severity
		if err := json.Unmarshal(b, &back); err != nil || back != s {
			t.Fatalf("%s: %v", b, err)
		}
	}
	if _, err := json.Marshal(Severity(9)); err == nil {
		t.Fatal("invalid severity marshalled")
	}
	var s Severity
	if json.Unmarshal([]byte(`"severe"`), &s) == nil {
		t.Fatal("unknown severity read")
	}
	if !(Critical > High && High > Medium && Medium > Low && Low > Info) {
		t.Fatal("severity order")
	}
}

func TestLengthClassAndAutonomy(t *testing.T) {
	for n, want := range map[int]LengthClass{0: L8, 8: L8, 9: L16, 32: L32, 33: L64, 128: L128, 129: LX} {
		if got := LengthClassOf(n); got != want {
			t.Errorf("%d: %s want %s", n, got, want)
		}
	}
	if !Autonomous.Looser(AutonomyUnknown) || !AutonomyUnknown.Looser(Ask) || !Ask.Looser(Deny) || Deny.Looser(Ask) {
		t.Error("autonomy order")
	}
}

func TestSchemaVersion(t *testing.T) {
	if sc, err := CheckSchema("muster.census/1.3", "census", 1); err != nil || sc.Minor != 3 || sc.String() != "muster.census/1.3" {
		t.Fatalf("%v %v", sc, err)
	}
	_, err := CheckSchema("muster.census/2.0", "census", 1)
	if !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("newer major: %v", err)
	}
	if err.Error() != "this census was written by a newer Muster (schema 2.x); upgrade Muster to read it" {
		t.Fatalf("message: %s", err)
	}
	for _, bad := range []string{"", "muster.census/1", "muster.census/01.0", "muster.snapshot/1.0", "muster.census/0.9",
		"muster.census/1.0\n", "Muster.census/1.0", "muster.census/1.0 \x1b[31m"} {
		if _, err := CheckSchema(bad, "census", 1); err == nil || errors.Is(err, ErrNewerSchema) {
			t.Errorf("%q accepted or misread: %v", bad, err)
		}
		if err != nil && strings.Contains(err.Error(), "\x1b") {
			t.Errorf("error echoes input")
		}
	}
}

var defOf = map[Kind]string{KindMcpServer: "mcp"}

func censusSchema(t *testing.T) *schemacheck.Schema {
	t.Helper()
	b, err := os.ReadFile("../../docs/architecture/formats/census.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRecordsRoundTripThroughSchema(t *testing.T) {
	s := censusSchema(t)
	recs := samples()
	if len(recs) != len(Kinds) {
		t.Fatalf("samples cover %d of %d kinds", len(recs), len(Kinds))
	}
	var all []json.RawMessage
	for _, r := range recs {
		if err := SetHash(r); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		def := defOf[r.RecordKind()]
		if def == "" {
			def = string(r.RecordKind())
		}
		if err := s.ValidateRef(b, "#/$defs/"+def); err != nil {
			t.Errorf("%s: %v", def, err)
			continue
		}
		back, err := DecodeRecord(b)
		if err != nil {
			t.Errorf("%s: decode: %v", def, err)
			continue
		}
		if !reflect.DeepEqual(back, r) {
			t.Errorf("%s: round trip changed the record", def)
		}
		b2, _ := json.Marshal(back)
		if !bytes.Equal(b, b2) {
			t.Errorf("%s: JSON not stable:\n%s\n%s", def, b, b2)
		}
		if r.RecordKind() != KindFinding {
			all = append(all, b)
		}
	}
	doc, _ := json.Marshal(map[string]any{
		"schema": "muster.census/1.0", "tenant": tenant, "taken_at": t0, "records": all,
		"findings": []Record{recs[len(recs)-1]}, "scores": []any{}, "coverage": map[string]any{},
	})
	if err := s.Validate(doc); err != nil {
		t.Errorf("census document: %v", err)
	}
}

func TestSchemaRefusesBadRecords(t *testing.T) {
	s := censusSchema(t)
	a := samples()[2].(*Agent)
	good, _ := json.Marshal(a)
	for name, mutate := range map[string]func(m map[string]any){
		"unknown field": func(m map[string]any) { m["extra"] = 1 },
		"bad id":        func(m map[string]any) { m["id"] = "ctx_000000000000" },
		"bad enum":      func(m map[string]any) { m["agent_kind"] = "robot" },
		"missing tool":  func(m map[string]any) { delete(m, "tool") },
		"score > 100":   func(m map[string]any) { m["score"] = 101 },
	} {
		var m map[string]any
		_ = json.Unmarshal(good, &m)
		mutate(m)
		b, _ := json.Marshal(m)
		if s.ValidateRef(b, "#/$defs/agent") == nil {
			t.Errorf("schema accepted %s", name)
		}
	}
}

func TestDecodeRecordRefuses(t *testing.T) {
	marker := `\u001b[31mEVIL`
	cases := map[string]string{
		"unknown kind":  `{"kind":"` + marker + `","id":"agt_000000000000"}`,
		"unknown field": `{"kind":"org","id":"org_000000000000","tenant":"acme","confidence":"declared","evidence":[],"` + marker + `":1}`,
		"wrong prefix":  `{"kind":"org","id":"agt_000000000000","tenant":"acme","confidence":"declared","evidence":[]}`,
		"trailing":      `{"kind":"org","id":"org_000000000000"} {"x":1}`,
		"not json":      "\x1b[31mEVIL",
		"bad severity":  `{"kind":"finding","id":"fnd_000000000000","severity":"` + marker + `"}`,
	}
	for name, in := range cases {
		_, err := DecodeRecord([]byte(in))
		if err == nil || !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.Contains(err.Error(), "EVIL") || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%s: error echoes input: %q", name, err.Error())
		}
	}
}

func TestRecordHashIgnoresVolatile(t *testing.T) {
	for _, r := range samples() {
		h1, _ := RecordHash(r)
		c := r.Rec()
		c.FirstSeen, c.LastSeen, c.Hash = t0.Add(99*time.Hour), t0.Add(100*time.Hour), "x"
		c.Evidence[0].Source = SourceID(tenant, "ff")
		switch x := r.(type) {
		case *Host:
			x.CollectedAt = time.Time{}
		case *Agent:
			x.SeenRunning = !x.SeenRunning
		}
		if h2, _ := RecordHash(r); h1 != h2 {
			t.Errorf("%s: volatile field changed the hash", r.RecordKind())
		}
	}
}

var volatileGo = map[string]bool{"Hash": true, "FirstSeen": true, "LastSeen": true, "CollectedAt": true, "SeenRunning": true}

func TestRecordHashSeesEveryOtherField(t *testing.T) {
	for _, r := range samples() {
		base, _ := RecordHash(r)
		v := reflect.ValueOf(r).Elem()
		var visit func(v reflect.Value, path string)
		visit = func(v reflect.Value, path string) {
			for i := range v.NumField() {
				f, sf := v.Field(i), v.Type().Field(i)
				if volatileGo[sf.Name] {
					continue
				}
				p := path + "." + sf.Name
				if sf.Anonymous {
					visit(f, p)
					continue
				}
				saved := reflect.New(f.Type()).Elem()
				saved.Set(f)
				if !mutate(f) {
					t.Errorf("%s%s: test cannot mutate %s", r.RecordKind(), p, f.Type())
					continue
				}
				if h, _ := RecordHash(r); h == base {
					t.Errorf("%s%s: change not seen by the hash", r.RecordKind(), p)
				}
				f.Set(saved)
			}
		}
		visit(v, "")
		if h, _ := RecordHash(r); h != base {
			t.Fatalf("%s: restore failed", r.RecordKind())
		}
	}
}

// mutate sets v to a different value of its type.
func mutate(v reflect.Value) bool {
	switch x := v.Addr().Interface().(type) {
	case *Text:
		*x = T(x.Raw() + "!")
	case *time.Time:
		*x = x.Add(time.Minute)
	case *Severity:
		*x = (*x + 1) % 5
	case *Legs:
		x.U.State = LegYes
	case *[]Evidence:
		*x = append(*x, Evidence{Path: T("x")})
	case **Acceptance:
		*x = &Acceptance{Reason: T("other")}
	case *map[string]Text:
		*x = map[string]Text{"other": T("v")}
	case *[]Text:
		*x = append(*x, T("more"))
	case *[]ID:
		*x = append(*x, "agt_ffffffffffff")
	case *[]string:
		*x = append(*x, "more")
	case **int:
		n := 1234
		*x = &n
	default:
		switch v.Kind() {
		case reflect.String:
			v.SetString(v.String() + "z")
		case reflect.Bool:
			v.SetBool(!v.Bool())
		case reflect.Int, reflect.Int64:
			v.SetInt(v.Int() + 1)
		case reflect.Float64:
			v.SetFloat(v.Float() + 1)
		default:
			return false
		}
	}
	return true
}

func TestNoteJSONCarriesNamesOnly(t *testing.T) {
	n := Note{Rule: "MS-901", Reason: "unknown-keys", Path: T("~alice/.claude.json"), Keys: Texts("newKey")}
	b, err := json.Marshal(n)
	if err != nil || !bytes.Contains(b, []byte(`"keys":["newKey"]`)) {
		t.Fatalf("%s %v", b, err)
	}
}

func TestPermissionRankIsKeptAndBounded(t *testing.T) {
	s := censusSchema(t)
	var p *Permission
	for _, r := range samples() {
		if x, ok := r.(*Permission); ok {
			p = x
		}
	}
	if p == nil || p.Rank == 0 {
		t.Fatal("the sample permission has no rank")
	}
	good, _ := json.Marshal(p)
	if !strings.Contains(string(good), `"rank":2`) {
		t.Errorf("rank not written: %s", good)
	}
	for name, rank := range map[string]any{"zero": 0, "negative": -1, "too high": 101, "text": "2", "fraction": 1.5} {
		var m map[string]any
		_ = json.Unmarshal(good, &m)
		m["rank"] = rank
		b, _ := json.Marshal(m)
		if s.ValidateRef(b, "#/$defs/permission") == nil {
			t.Errorf("schema accepted a %s rank", name)
		}
	}
	// A permission without a rank writes no rank field.
	q := *p
	q.Rank = 0
	b, _ := json.Marshal(&q)
	if strings.Contains(string(b), "rank") {
		t.Errorf("an unranked permission wrote a rank: %s", b)
	}
}
