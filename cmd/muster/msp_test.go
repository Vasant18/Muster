package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json/v2"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/store"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

// mspTenant describes the census one tenant gets in an MSP test.
type mspTenant struct {
	slug        string
	name        string // the tenant's display name
	marker      string // goes into names, paths and explanations, so output can be searched for it
	agents      int
	crit        int
	shareNames  bool
	shareHosts  bool
	staleHost   bool
	staleRepo   bool
	takenAt     time.Time
	expected    *int
	noSnapshots bool
}

func (m mspTenant) displayName() string {
	if m.name != "" {
		return m.name
	}
	return "Name " + m.slug
}

func (m mspTenant) agentName() string { return "agent" + m.marker }
func (m mspTenant) hostName() string  { return "host" + m.marker }
func (m mspTenant) repoName() string  { return "repo" + m.marker }
func (m mspTenant) evidence() []string {
	return []string{"path" + m.marker, "explain" + m.marker, "owner" + m.marker}
}

func mspCensus(m mspTenant) *census.Snapshot {
	at := m.takenAt
	if at.IsZero() {
		at = t0
	}
	src := model.SourceID(m.slug, strings.Repeat("0", 63)+"1")
	common := func(k model.Kind, id model.ID) model.Common {
		return model.Common{ID: id, Kind: k, Tenant: m.slug, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: src, Path: model.T("/home/" + m.evidence()[0]), Line: 1}}}
	}
	host := model.HostID(m.slug, model.HostLocator([]byte("key-"+m.slug), m.hostName(), true))
	s := &census.Snapshot{Schema: census.Schema, Tenant: m.slug, TakenAt: at, Muster: "test",
		Coverage: census.Coverage{HostsCollected: 1, HostsExpected: m.expected},
		Inputs:   []census.Input{{Bundle: "b.muster.tgz", Host: host, CollectedAt: at}}}
	s.Records = append(s.Records, &model.Host{Common: common(model.KindHost, host), Hostname: model.T(m.hostName()), OS: model.Linux})
	if m.staleHost {
		s.Coverage.StaleHosts = []model.ID{host}
	}
	if m.staleRepo {
		s.Coverage.StaleRepos = []string{m.repoName()}
	}
	var first model.ID
	for i := range m.agents {
		id := model.AgentID(m.slug, host, "tool", "user"+string(rune('a'+i)), "user")
		if i == 0 {
			first = id
		}
		score := 20 + 15*i
		s.Records = append(s.Records, &model.Agent{Common: common(model.KindAgent, id), Name: model.T(m.agentName() + string(rune('a'+i))),
			AgentKind: model.CodingAgent, Tool: "tool", Host: host, Registry: model.RegistryUnknown, Score: &score})
		s.Scores = append(s.Scores, census.Score{Subject: id, Score: score})
	}
	for i := range m.crit {
		id := model.FindingID(m.slug, "MS-001", first, []model.ID{model.NewID(m.slug, model.KindSource, "e"+string(rune('a'+i)))})
		s.Findings = append(s.Findings, model.Finding{Common: common(model.KindFinding, id), Rule: "MS-001", Subject: first,
			Severity: model.Critical, State: model.StateOpen, Opened: at.Add(-time.Hour), Explanation: model.T(m.evidence()[1])})
	}
	return s
}

// mspHome makes the tenants and writes their censuses straight into the store.
func (ta *testApp) mspHome(t *testing.T, ms ...mspTenant) {
	t.Helper()
	for _, m := range ms {
		if c := ta.do("tenant", "init", m.slug, "--name", m.displayName()); c != exitOK {
			t.Fatalf("init %s: %d %s", m.slug, c, ta.err.String())
		}
		ta.mspSettings(t, m.slug, "msp_share_names", m.shareNames)
		ta.mspSettings(t, m.slug, "show_hostnames_in_msp_view", m.shareHosts)
		if !m.noSnapshots {
			ta.mspStore(t, m.slug, mspCensus(m))
		}
	}
}

func (ta *testApp) mspSettings(t *testing.T, slug, key string, on bool) {
	t.Helper()
	if !on {
		return
	}
	ta.mspTenantDo(t, slug, func(tn tenantFiles) {
		cur, err := tn.ReadFile("tenant.toml", 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if err := tn.WriteFile("tenant.toml", append(cur, []byte(key+" = true\n")...)); err != nil {
			t.Fatal(err)
		}
	})
}

type tenantFiles interface {
	ReadFile(string, int64) ([]byte, error)
	WriteFile(string, []byte) error
}

func (ta *testApp) mspTenantDo(t *testing.T, slug string, f func(tenantFiles)) {
	t.Helper()
	h, err := ta.home()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	tn, err := h.Open(slug)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	f(tn)
}

func (ta *testApp) mspStore(t *testing.T, slug string, s *census.Snapshot) string {
	t.Helper()
	data, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h, err := ta.home()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	tn, err := h.Open(slug)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	root, err := tn.Sub("snapshots")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	name, err := store.New(root, slug).Write(data)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func (ta *testApp) msp(t *testing.T, args ...string) (string, int) {
	t.Helper()
	ta.out.Reset()
	ta.err.Reset()
	c := ta.do(append([]string{"msp"}, args...)...)
	return ta.out.String(), c
}

var mspFormats = [][]string{{}, {"--format", "table"}, {"--format", "json"}, {"--json"}, {"--format", "md"}}

func isJSON(args []string) bool {
	return slices.Contains(args, "json") || slices.Contains(args, "--json")
}

func mspDoc(t *testing.T, out string) (doc struct {
	Totals  map[string]any   `json:"totals"`
	Limits  map[string]any   `json:"limits"`
	Tenants []map[string]any `json:"tenants"`
	Unread  []map[string]any `json:"unread"`
}) {
	t.Helper()
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return doc
}

func (m mspTenant) names() []string { return []string{m.agentName(), m.hostName(), m.repoName()} }

func TestMSPNoNamesByDefault(t *testing.T) {
	ta := newTestApp(t)
	a := mspTenant{slug: "a", marker: "MarkA", agents: 2, crit: 1, staleHost: true, staleRepo: true}
	b := mspTenant{slug: "b", marker: "MarkB", agents: 1, staleHost: true, staleRepo: true}
	ta.mspHome(t, a, b)
	for _, args := range mspFormats {
		out, c := ta.msp(t, args...)
		if c != exitOK {
			t.Fatalf("%v: exit %d %s", args, c, ta.err.String())
		}
		for _, m := range []mspTenant{a, b} {
			for _, leak := range append(m.evidence(), m.names()...) {
				if strings.Contains(out+ta.err.String(), leak) {
					t.Errorf("%v: %q is in the output though the tenant shares no names", args, leak)
				}
			}
		}
	}
}

// block gives the lines under the heading that names slug in table and
// markdown output.
func mspBlock(out, slug string) map[string]bool {
	in, lines := false, map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(l, "names in ") || strings.HasPrefix(l, "## Names in "):
			in = strings.Fields(strings.NewReplacer("names in ", "", "## Names in ", "").Replace(l))[0] == slug
		case strings.TrimSpace(l) == "":
			in = in && len(lines) == 0
		case in:
			lines[l] = true
		}
	}
	return lines
}

func TestMSPOneTenantsNamesNeverReachAnother(t *testing.T) {
	ta := newTestApp(t)
	a := mspTenant{slug: "a", marker: "MarkA", agents: 2, crit: 1, staleHost: true, staleRepo: true, shareNames: true, shareHosts: true}
	b := mspTenant{slug: "b", marker: "MarkB", agents: 1, crit: 1, staleHost: true, staleRepo: true}
	ta.mspHome(t, a, b)
	for _, args := range mspFormats {
		out, c := ta.msp(t, args...)
		if c != exitOK {
			t.Fatalf("%v: exit %d %s", args, c, ta.err.String())
		}
		for _, leak := range append(b.evidence(), b.names()...) {
			if strings.Contains(out, leak) {
				t.Errorf("%v: B's %q is in the output", args, leak)
			}
		}
		for _, hidden := range a.evidence() {
			if strings.Contains(out, hidden) {
				t.Errorf("%v: evidence %q is in the output", args, hidden)
			}
		}
		for _, name := range a.names() {
			if !strings.Contains(out, name) {
				t.Errorf("%v: A allows names but %q is missing", args, name)
			}
		}
		if isJSON(args) {
			doc := mspDoc(t, out)
			for _, ten := range doc.Tenants {
				if _, has := ten["names"]; has != (ten["slug"] == "a") {
					t.Errorf("tenant %v: names present=%v", ten["slug"], has)
				}
			}
			for k, v := range doc.Totals {
				if _, ok := v.(float64); !ok {
					t.Errorf("total %s is %T, not a number", k, v)
				}
			}
			continue
		}
		inA := mspBlock(out, "a")
		for _, line := range strings.Split(out, "\n") {
			for _, name := range a.names() {
				if strings.Contains(line, name) && !inA[line] {
					t.Errorf("%v: %q is outside the block of the tenant that allows it: %q", args, name, line)
				}
			}
		}
	}
}

func TestMSPSettingsAreSeparate(t *testing.T) {
	for _, c := range []struct{ share, host bool }{{true, false}, {false, true}} {
		ta := newTestApp(t)
		a := mspTenant{slug: "a", marker: "MarkA", agents: 1, staleHost: true, staleRepo: true, shareNames: c.share, shareHosts: c.host}
		ta.mspHome(t, a)
		out, code := ta.msp(t, "--json")
		if code != exitOK {
			t.Fatalf("exit %d %s", code, ta.err.String())
		}
		if got := strings.Contains(out, a.agentName()) || strings.Contains(out, a.repoName()); got != c.share {
			t.Errorf("share_names=%v: agent or repository name shown=%v", c.share, got)
		}
		if got := strings.Contains(out, a.hostName()); got != c.host {
			t.Errorf("show_hostnames=%v: hostname shown=%v", c.host, got)
		}
	}
}

func TestMSPOutputMatchesSchemaAndGolden(t *testing.T) {
	ta := newTestApp(t)
	exp := 3
	a := mspTenant{slug: "acme", marker: "Acme", agents: 3, crit: 2, staleHost: true, staleRepo: true, shareNames: true, shareHosts: true,
		takenAt: t0.Add(-72 * time.Hour), expected: &exp}
	b := mspTenant{slug: "bolt", marker: "Bolt", agents: 1, takenAt: t0.Add(-time.Hour)}
	ta.mspHome(t, a, b, mspTenant{slug: "empty", marker: "Empty", noSnapshots: true})
	old := b
	old.agents, old.takenAt = 0, t0.Add(-24*time.Hour*8)
	ta.mspStore(t, "bolt", mspCensus(old))
	schema, err := schemacheck.Compile(read(t, "../../docs/architecture/formats/msp.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		name string
		args []string
	}{{"msp.txt", nil}, {"msp.json", []string{"--json"}}, {"msp.md", []string{"--format", "md"}}} {
		out, code := ta.msp(t, f.args...)
		if code != exitRefused {
			t.Fatalf("%s: exit %d, want 3 for the tenant with no census: %s", f.name, code, ta.err.String())
		}
		golden(t, f.name, []byte(out))
		if f.name == "msp.json" {
			if err := schema.Validate([]byte(out)); err != nil {
				t.Errorf("schema: %v\n%s", err, out)
			}
		}
	}
}

func TestMSPTrend(t *testing.T) {
	ta := newTestApp(t)
	cur := mspTenant{slug: "a", marker: "MarkA", agents: 3, crit: 1}
	ta.mspHome(t, cur)
	old := cur
	old.agents, old.crit, old.takenAt = 1, 0, t0.Add(-7*24*time.Hour)
	ta.mspStore(t, "a", mspCensus(old))
	out, code := ta.msp(t, "--json")
	if code != exitOK {
		t.Fatalf("exit %d %s", code, ta.err.String())
	}
	tr, _ := mspDoc(t, out).Tenants[0]["trend"].(map[string]any)
	if tr["agents"] != 2.0 || tr["critical"] != 1.0 || tr["opened"] != 1.0 {
		t.Errorf("trend %v", tr)
	}

	// a census before that cannot be read costs the trend, not the tenant
	ta2 := newTestApp(t)
	ta2.mspHome(t, cur)
	ta2.mspJunk(t, "a", "20270101T000000Z-aaaaaaaaaaaa.json.gz", "JunkMarker", 0o400)
	out, code = ta2.msp(t, "--json")
	d := mspDoc(t, out)
	if code != exitOK || d.Tenants[0]["trend"] != nil || d.Tenants[0]["trend_note"] != "previous-digest-mismatch" {
		t.Errorf("exit %d note %v", code, d.Tenants[0]["trend_note"])
	}
}

// mspJunk puts a gzip file under a snapshot name that its content does not match.
func (ta *testApp) mspJunk(t *testing.T, slug, name, content string, mode fs.FileMode) {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(`{"junk":"` + content + `"}`))
	zw.Close()
	p := filepath.Join(ta.env["MUSTER_HOME"], "tenants", slug, "snapshots", name)
	if err := os.WriteFile(p, b.Bytes(), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func TestMSPUnreadTenantNeverStopsOthersOrLeaks(t *testing.T) {
	ta := newTestApp(t)
	good := []mspTenant{{slug: "a", marker: "MarkA", agents: 1}, {slug: "b", marker: "MarkB", agents: 1}}
	bad := []mspTenant{
		{slug: "c-loose", marker: "MarkC", agents: 1}, {slug: "d-corrupt", marker: "MarkD", agents: 1},
		{slug: "e-none", marker: "MarkE", noSnapshots: true}, {slug: "f-settings", marker: "MarkF", agents: 1},
		{slug: "h-foreign", marker: "MarkH", noSnapshots: true},
	}
	ta.mspHome(t, append(good, bad...)...)
	home := ta.env["MUSTER_HOME"]
	snaps := func(slug string) string { return filepath.Join(home, "tenants", slug, "snapshots") }
	entries, _ := os.ReadDir(snaps("c-loose"))
	if err := os.Chmod(filepath.Join(snaps("c-loose"), entries[0].Name()), 0o644); err != nil {
		t.Fatal(err)
	}
	ta.mspJunk(t, "d-corrupt", "29990101T000000Z-aaaaaaaaaaaa.json.gz", "CorruptMarker", 0o400)
	ta.mspTenantDo(t, "f-settings", func(tn tenantFiles) {
		if err := tn.WriteFile("tenant.toml", []byte("name = = SettingsMarker\n")); err != nil {
			t.Fatal(err)
		}
	})
	// h holds a snapshot that belongs to a
	aEntries, _ := os.ReadDir(snaps("a"))
	data := read(t, filepath.Join(snaps("a"), aEntries[0].Name()))
	if err := os.WriteFile(filepath.Join(snaps("h-foreign"), aEntries[0].Name()), data, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "tenants", "a"), filepath.Join(home, "tenants", "g-link")); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"c-loose": "loose-mode", "d-corrupt": "digest-mismatch", "e-none": "no-snapshot",
		"f-settings": "settings-invalid", "g-link": "link", "h-foreign": "wrong-tenant"}
	for _, args := range mspFormats {
		out, c := ta.msp(t, args...)
		if c != exitRefused {
			t.Errorf("%v: exit %d, want 3", args, c)
		}
		for _, leak := range []string{"CorruptMarker", "SettingsMarker", "MarkA", "MarkC", "MarkD", "MarkE", "MarkF", "MarkH", home} {
			if strings.Contains(out+ta.err.String(), leak) {
				t.Errorf("%v: %q reaches the output", args, leak)
			}
		}
		if isJSON(args) {
			doc := mspDoc(t, out)
			if len(doc.Tenants) != 2 || len(doc.Unread) != len(want) {
				t.Fatalf("%d tenants, %d unread: %s", len(doc.Tenants), len(doc.Unread), out)
			}
			for _, u := range doc.Unread {
				if want[u["tenant"].(string)] != u["reason"] {
					t.Errorf("%v: reason %v, want %q", u["tenant"], u["reason"], want[u["tenant"].(string)])
				}
			}
			continue
		}
		for slug, reason := range want {
			if plain := strings.ReplaceAll(out, `\`, ""); !strings.Contains(plain, slug+"  "+reason) && !strings.Contains(plain, slug+": "+reason) {
				t.Errorf("%v: %s with %s is not listed:\n%s", args, slug, reason, out)
			}
		}
	}
}

func TestMSPBounds(t *testing.T) {
	ta := newTestApp(t)
	for _, s := range []string{"t1", "t2", "t3", "t4", "t5"} {
		ta.mspHome(t, mspTenant{slug: s, marker: "Mark" + s, agents: 1})
	}
	defer func(n int, b int64) { mspMaxTenants, mspMaxSnapshot = n, b }(mspMaxTenants, mspMaxSnapshot)
	mspMaxTenants = 3
	out, c := ta.msp(t, "--json")
	doc := mspDoc(t, out)
	if c != exitRefused || len(doc.Tenants) != 3 || doc.Limits["tenants_found"] != 5.0 || doc.Limits["tenants_skipped"] != 2.0 || doc.Limits["max_tenants"] != 3.0 {
		t.Errorf("exit %d, %d tenants, limits %v", c, len(doc.Tenants), doc.Limits)
	}
	for _, args := range [][]string{nil, {"--format", "md"}} {
		if out, _ := ta.msp(t, args...); !strings.Contains(out, "2 not opened") || strings.Contains(out, "t4") {
			t.Errorf("%v: the limit is not reported or a skipped tenant is shown:\n%s", args, out)
		}
	}

	mspMaxTenants, mspMaxSnapshot = 100, 64
	out, c = ta.msp(t, "--json")
	doc = mspDoc(t, out)
	if c != exitRefused || len(doc.Tenants) != 0 || len(doc.Unread) != 5 || doc.Unread[0]["reason"] != "too-large" {
		t.Errorf("snapshot limit: exit %d, %d tenants, unread %v", c, len(doc.Tenants), doc.Unread)
	}
}

func TestMSPWritesNothing(t *testing.T) {
	ta := newTestApp(t)
	ta.mspHome(t, mspTenant{slug: "a", marker: "MarkA", agents: 1, shareNames: true}, mspTenant{slug: "b", marker: "MarkB", agents: 1})
	list := func() []string {
		var out []string
		filepath.WalkDir(ta.env["MUSTER_HOME"], func(p string, d fs.DirEntry, err error) error {
			fi, _ := d.Info()
			out = append(out, p+"|"+fi.Mode().String()+"|"+fi.ModTime().String())
			return nil
		})
		return out
	}
	before := list()
	for _, args := range mspFormats {
		ta.msp(t, args...)
	}
	if after := list(); !slices.Equal(before, after) {
		t.Error("muster msp changed the home")
	}
}

func TestMSPEmptyHomeAndUsage(t *testing.T) {
	ta := newTestApp(t)
	for _, args := range mspFormats {
		if out, c := ta.msp(t, args...); c != exitOK || out == "" {
			t.Errorf("%v: exit %d", args, c)
		}
	}
	for _, args := range [][]string{{"--format", "xml"}, {"extra"}, {"--nope"}, {"--tenant", "a"}, {"--json", "--format", "md"}} {
		if _, c := ta.msp(t, args...); c != exitUsage {
			t.Errorf("%v: exit %d, want 2", args, c)
		}
	}
}

func TestMSPHostileNamesAreEscaped(t *testing.T) {
	ta := newTestApp(t)
	a := mspTenant{slug: "a", name: "Name\x1b[31m|<b>=1+1\u200b", marker: "Mark\x1b[31m|<b>=1+1\u200b", agents: 1, staleHost: true, staleRepo: true, shareNames: true, shareHosts: true}
	ta.mspHome(t, a)
	for _, args := range mspFormats {
		out, c := ta.msp(t, args...)
		if c != exitOK {
			t.Fatalf("%v: exit %d %s", args, c, ta.err.String())
		}
		if strings.ContainsAny(out, "\x1b\u200b") {
			t.Errorf("%v: a control or invisible character reaches the output", args)
		}
	}
}

func TestMSPLongTenantNameIsCut(t *testing.T) {
	ta := newTestApp(t)
	ta.mspHome(t, mspTenant{slug: "a", marker: "MarkA", agents: 1})
	ta.mspTenantDo(t, "a", func(tn tenantFiles) {
		cur, _ := tn.ReadFile("tenant.toml", 1<<20)
		cur = bytes.Replace(cur, []byte(`name = "Name a"`), []byte(`name = "`+strings.Repeat("n", 1000)+`"`), 1)
		if err := tn.WriteFile("tenant.toml", cur); err != nil {
			t.Fatal(err)
		}
	})
	out, c := ta.msp(t, "--json")
	if c != exitOK {
		t.Fatalf("exit %d %s", c, ta.err.String())
	}
	if name, _ := mspDoc(t, out).Tenants[0]["name"].(string); len(name) != mspMaxName {
		t.Errorf("name is %d bytes", len(name))
	}
}
