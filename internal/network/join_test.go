package network

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/model"
)

var (
	hostA = model.HostID("acme", "laptop-a")
	hostB = model.HostID("acme", "laptop-b")
)

// prox builds a proxy export; each row is time, client address, device name, destination.
func prox(rows ...[4]string) string {
	var b strings.Builder
	b.WriteString("time,cip,devicehostname,host,action\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "%s,%s,%s,%s,allowed\n", r[0], r[1], r[2], r[3])
	}
	return b.String()
}

func stored(t testing.TB, source, name string, csv string, mod ...func(*Options)) StoredImport {
	t.Helper()
	o := opts(t, source)
	o.TZ = time.UTC
	for _, m := range mod {
		m(&o)
	}
	imp, _, err := Read([]File{textFile(ProxyCSV, csv)}, o)
	if err != nil {
		t.Fatal(err)
	}
	return StoredImport{Name: name, SHA256: digestOf(name, csv), Imp: imp}
}

func claude(host model.ID) AgentFact {
	return AgentFact{ID: model.AgentID("acme", host, "claude-code", "alice", "user"), Tool: "claude-code", Kind: model.CodingAgent}
}

func params(t testing.TB, hosts ...HostFacts) Params {
	return Params{Tenant: "acme", Now: testNow, WindowDays: 30, AddressDays: 1, HostStaleDays: 30, Scope: testScope(t),
		List: builtinList(t), Hosts: hosts}
}

func laptop(id model.ID, name string, addrs ...string) HostFacts {
	h := HostFacts{ID: id, Hostname: name, CollectedAt: testNow.Add(-time.Hour), Agents: []AgentFact{claude(id)}}
	for _, a := range addrs {
		ad, _ := ParseAddr(a)
		h.Addresses = append(h.Addresses, ad)
	}
	return h
}

// observed returns the observed-client agents of a result.
func observed(res Result) []*model.Agent {
	var out []*model.Agent
	for _, s := range res.Sources {
		for _, r := range s.Records {
			if a, ok := r.(*model.Agent); ok {
				out = append(out, a)
			}
		}
	}
	slices.SortFunc(out, func(a, b *model.Agent) int { return strings.Compare(string(a.ID), string(b.ID)) })
	return out
}

func dump(res Result) string {
	b, err := json.Marshal(res)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func mode(a *model.Agent, k string) string { return a.Modes[k].Raw() }

func deepseek(c, name string) [4]string { return [4]string{iso(10, 0, 5), c, name, "api.deepseek.com"} }

func TestNetworkHostMatchOnlyByEvidence(t *testing.T) {
	csv := prox(
		deepseek("10.20.1.5", "alice-mbp.corp.acme.example"),
		deepseek("10.20.1.9", "alice"),
		deepseek("10.20.1.7", "bobs-pc.corp.acme.example"),
		deepseek("10.20.9.9", "-"),
	)
	si := stored(t, "proxy:p", "a.json.gz", csv)
	// names equal in whole, or with a scope suffix, match; a prefix, a shared subnet or a shared last octet do not
	p := params(t, laptop(hostA, "alice-mbp"), laptop(hostB, "bob", "10.20.1.99"))
	got := map[string]*model.Agent{}
	for _, a := range observed(Join(p, []StoredImport{si})) {
		got[a.Name.Raw()] = a
	}
	if a := got["alice-mbp.corp.acme.example"]; a == nil || a.Host != hostA || mode(a, model.ModeNetMatch) != "name" {
		t.Errorf("full name did not match: %+v", a)
	}
	for _, n := range []string{"alice", "bobs-pc.corp.acme.example"} {
		if a := got[n]; a == nil || a.Host != "" || mode(a, model.ModeNetMatch) != "unattributed" {
			t.Errorf("%s must stay unattributed: %+v", n, a)
		}
	}
	if a := got["10.20.9.9"]; a != nil && a.Host != "" {
		t.Errorf("an address with no evidence matched %v", a.Host)
	}
	// a recorded address inside the window is evidence
	csv2 := prox(deepseek("10.20.1.99", "-"))
	res := Join(p, []StoredImport{stored(t, "proxy:p", "b.json.gz", csv2)})
	if a := observed(res); len(a) != 1 || a[0].Host != hostB || mode(a[0], model.ModeNetMatch) != "address" {
		t.Errorf("recorded address: %+v", a)
	}
	// a map row is evidence, a row that names a host that was not collected is not
	p.Map = []MapRow{{Client: "addr:10.20.9.9", Host: hostA}, {Client: "addr:10.20.1.9", Host: model.HostID("acme", "unknown")}}
	for _, a := range observed(Join(p, []StoredImport{si})) {
		switch a.Name.Raw() {
		case "10.20.9.9":
			if a.Host != hostA || mode(a, model.ModeNetMatch) != "map" {
				t.Errorf("map row: %+v", a)
			}
		case "alice":
			if a.Host != "" {
				t.Errorf("map row for a host that was not collected matched %v", a.Host)
			}
		}
	}
}

func TestNetworkConflictingEvidenceUnattributed(t *testing.T) {
	csv := prox(deepseek("10.20.1.5", "shared-name"))
	si := []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)}
	twin := Join(params(t, laptop(hostA, "shared-name"), laptop(hostB, "shared-name")), si)
	a := observed(twin)
	if len(a) != 1 || a[0].Host != "" || mode(a[0], model.ModeNetMatch) != "conflict" || !strings.Contains(mode(a[0], model.ModeNetMatchDetail), string(hostA)) ||
		!strings.Contains(mode(a[0], model.ModeNetMatchDetail), string(hostB)) {
		t.Fatalf("two hosts with one name: %+v", a)
	}
	// a name that names one host and a map row that names another
	p := params(t, laptop(hostA, "shared-name"), laptop(hostB, "other"))
	p.Map = []MapRow{{Client: "name:shared-name", Host: hostB}}
	if a := observed(Join(p, si)); len(a) != 1 || a[0].Host != "" || mode(a[0], model.ModeNetMatch) != "conflict" {
		t.Fatalf("two kinds of evidence that disagree: %+v", a)
	}
	// two kinds that agree match
	p.Map = []MapRow{{Client: "name:shared-name", Host: hostA}}
	if a := observed(Join(p, si)); len(a) != 1 || a[0].Host != hostA {
		t.Fatalf("agreeing evidence: %+v", a)
	}
}

func TestNetworkAddressEvidenceExpires(t *testing.T) {
	csv := prox([4]string{iso(10, 0, 5), "10.20.1.5", "-", "api.deepseek.com"})
	si := []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)}
	h := laptop(hostA, "alice-mbp", "10.20.1.5")
	h.CollectedAt = testNow.Add(-6 * 24 * time.Hour)
	a := observed(Join(params(t, h), si))
	if len(a) != 1 || a[0].Host != "" || !strings.Contains(mode(a[0], model.ModeNetMatchDetail), "out of date") {
		t.Fatalf("old address evidence: %+v", a)
	}
	h.CollectedAt = testNow.Add(-26 * time.Hour)
	if a := observed(Join(params(t, h), si)); len(a) != 1 || a[0].Host != hostA {
		t.Fatalf("a day apart is inside the window: %+v", a)
	}
	p := params(t, h)
	p.AddressDays = 7
	h.CollectedAt = testNow.Add(-6 * 24 * time.Hour)
	p.Hosts = []HostFacts{h}
	if a := observed(Join(p, si)); len(a) != 1 || a[0].Host != hostA {
		t.Fatalf("a wider window: %+v", a)
	}
}

func TestNetworkSharedAddressNeverMatched(t *testing.T) {
	csv := prox(deepseek("10.20.0.53", "-"))
	si := []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)}
	p := params(t, laptop(hostA, "alice-mbp", "10.20.0.53"))
	p.Map = []MapRow{{Client: "addr:10.20.0.53", Host: hostA}}
	a := observed(Join(p, si))
	if len(a) != 1 || a[0].Host != "" || mode(a[0], model.ModeNetClient) != "shared" {
		t.Fatalf("a shared address matched: %+v", a)
	}
	// the tenant's list is applied when the census is built, so an address added to it later is shared in old imports
	plain := stored(t, "proxy:p", "b.json.gz", csv, func(o *Options) { o.Scope.Shared = nil })
	if a := observed(Join(p, []StoredImport{plain})); len(a) != 1 || a[0].Host != "" || mode(a[0], model.ModeNetClient) != "shared" {
		t.Fatalf("an address listed after the import: %+v", a)
	}
}

func TestNetworkUnattributedIsNotAHost(t *testing.T) {
	csv := prox(deepseek("10.20.4.4", "-"))
	a := observed(Join(params(t, laptop(hostA, "alice-mbp")), []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)}))
	if len(a) != 1 || a[0].Host != "" || a[0].OSUser.Raw() != "" || len(a[0].Contexts) != 0 || a[0].Name.Raw() != "10.20.4.4" ||
		a[0].AgentKind != model.ObservedClient || a[0].Confidence != model.Observed || a[0].Tool != "network" {
		t.Fatalf("unattributed client: %+v", a)
	}
	if want := model.AgentID("acme", "", "network", "", "addr:10.20.4.4"); a[0].ID != want {
		t.Errorf("ID %v, want %v", a[0].ID, want)
	}
}

func TestNetworkWindowExcludesOldUsage(t *testing.T) {
	old := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).Format(time.RFC3339)
	csv := prox([4]string{old, "10.20.4.4", "-", "api.deepseek.com"})
	si := stored(t, "proxy:p", "a.json.gz", csv)
	if a := observed(Join(params(t), []StoredImport{si})); len(a) != 0 {
		t.Fatalf("usage 38 days old: %+v", a)
	}
	p := params(t)
	p.WindowDays, p.HostStaleDays = 60, 60
	if a := observed(Join(p, []StoredImport{si})); len(a) != 1 {
		t.Fatalf("a wider window: %+v", a)
	}
}

func TestNetworkIDsStable(t *testing.T) {
	csv := prox(deepseek("10.20.4.4", "-"))
	first := observed(Join(params(t), []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)}))
	later := observed(Join(params(t), []StoredImport{stored(t, "proxy:p", "a.json.gz", csv), stored(t, "proxy:p", "b.json.gz", prox(deepseek("10.20.4.4", "-")))}))
	if len(first) != 1 || len(later) != 1 || first[0].ID != later[0].ID {
		t.Fatalf("an ID changed with a later import: %v %v", first, later)
	}
	o := opts(t, "proxy:p")
	o.Tenant = "other"
	o.TZ = time.UTC
	imp, _, err := Read([]File{textFile(ProxyCSV, csv)}, o)
	if err != nil {
		t.Fatal(err)
	}
	p := params(t)
	p.Tenant = "other"
	o2 := observed(Join(p, []StoredImport{{Name: "a.json.gz", SHA256: digestOf("x"), Imp: imp}}))
	if len(o2) != 1 || o2[0].ID == first[0].ID {
		t.Fatalf("two tenants share an ID: %v %v", o2, first)
	}
}

func TestNetworkTenantIsolation(t *testing.T) {
	o := opts(t, "proxy:p")
	o.Tenant = "other"
	o.TZ = time.UTC
	imp, _, err := Read([]File{textFile(ProxyCSV, prox(deepseek("10.20.4.4", "-")))}, o)
	if err != nil {
		t.Fatal(err)
	}
	res := Join(params(t), []StoredImport{{Name: "a.json.gz", SHA256: digestOf("x"), Imp: imp}})
	if len(res.Sources) != 0 || len(observed(res)) != 0 {
		t.Fatalf("another tenant's import was read: %+v", res)
	}
}

func TestNetworkAbsenceNeverFires(t *testing.T) {
	res := Join(params(t, laptop(hostA, "alice-mbp")), nil)
	if len(res.Sources) != 0 || len(res.Attached) != 0 {
		t.Fatalf("no import gave something: %+v", res)
	}
}

func TestNetworkPartialNeverProvesAbsence(t *testing.T) {
	csv := prox(deepseek("10.20.4.4", "-"))
	first := stored(t, "proxy:p", "a.json.gz", csv)
	cut := stored(t, "proxy:p", "b.json.gz", "time,cip,host,action\n"+iso(12, 0, 0)+",10.20.4.5,example.org,allowed", func(o *Options) {
		o.Partial = true
		o.Covers = &Window{Start: time.Date(2027, 1, 7, 0, 0, 0, 0, time.UTC), End: time.Date(2027, 1, 7, 23, 0, 0, 0, time.UTC)}
	})
	a := observed(Join(params(t), []StoredImport{first, cut}))
	if len(a) != 1 || a[0].Name.Raw() != "10.20.4.4" {
		t.Fatalf("a later, partial import removed an observation: %+v", a)
	}
	var partial bool
	for _, s := range Join(params(t), []StoredImport{first, cut}).Sources {
		for _, n := range s.Notices {
			partial = partial || n.Reason == NoticePartial
		}
	}
	if !partial {
		t.Error("the partial import is not reported")
	}
}

func TestNetworkOrderIndependent(t *testing.T) {
	a := stored(t, "proxy:p", "a.json.gz", prox(deepseek("10.20.4.4", "-"), deepseek("10.20.4.5", "alice-mbp")))
	b := stored(t, "proxy:q", "b.json.gz", prox(deepseek("10.20.4.4", "-")))
	c := stored(t, "proxy:p", "c.json.gz", prox([4]string{iso(11, 0, 0), "10.20.4.4", "-", "api.mistral.ai"}))
	p := params(t, laptop(hostA, "alice-mbp"))
	want := dump(Join(p, []StoredImport{a, b, c}))
	for _, order := range [][]StoredImport{{c, b, a}, {b, a, c}, {c, a, b}} {
		if got := dump(Join(p, order)); got != want {
			t.Fatalf("the order of the imports changed the result:\n%s\n%s", want, got)
		}
	}
}

func TestMS040ExplainedProviders(t *testing.T) {
	anth := prox([4]string{iso(10, 0, 5), "10.20.1.5", "alice-mbp", "api.anthropic.com"})
	mist := prox([4]string{iso(10, 0, 5), "10.20.1.5", "alice-mbp", "api.mistral.ai"})
	h := laptop(hostA, "alice-mbp")
	// a tool in the entry's tools explains it, and a proxy request shows the program ran
	res := Join(params(t, h), []StoredImport{stored(t, "proxy:p", "a.json.gz", anth)})
	if len(observed(res)) != 0 || res.Attached[h.Agents[0].ID] == nil || !res.Attached[h.Agents[0].ID].Running || len(res.Attached[h.Agents[0].ID].Evidence) == 0 {
		t.Fatalf("claude-code does not explain anthropic: %+v", res)
	}
	// a provider that tool does not call is not explained
	if a := observed(Join(params(t, h), []StoredImport{stored(t, "proxy:p", "a.json.gz", mist)})); len(a) != 1 || a[0].Host != hostA {
		t.Fatalf("mistral lookups are explained by claude-code: %+v", a)
	}
	// an agent kind that calls any provider explains it
	fw := h
	fw.Agents = []AgentFact{{ID: model.AgentID("acme", hostA, "langgraph", "alice", "user"), Tool: "langgraph", Kind: model.FrameworkApp}}
	if a := observed(Join(params(t, fw), []StoredImport{stored(t, "proxy:p", "a.json.gz", mist)})); len(a) != 0 {
		t.Fatalf("a framework app does not explain mistral: %+v", a)
	}
	// a lookup alone does not show that a program ran
	dns := dnsTSV([6]string{epoch(10, 0, 1), "10.20.1.5", "api.anthropic.com", "NOERROR", "-", "300"})
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, dns)}, opts(t, "zeek:z"))
	p := params(t, laptop(hostA, "alice-mbp", "10.20.1.5"))
	p.AddressDays = 3
	res = Join(p, []StoredImport{{Name: "z.json.gz", SHA256: digestOf("z"), Imp: imp}})
	if at := res.Attached[h.Agents[0].ID]; at == nil || at.Running {
		t.Fatalf("a lookup alone set seen_running: %+v", at)
	}
	// VEIL for a mapped plane explains its provider, and a plane with no map row explains nothing
	vl := `{"ts_ms":` + fmt.Sprint(time.Date(2027, 1, 7, 10, 0, 0, 0, time.UTC).UnixMilli()) + `,"action":"forwarded","format":"anthropic","model":"m"}` + "\n"
	vimp, _ := mustRead(t, []File{textFile(VeilAudit, vl)}, opts(t, "veil:ci"))
	vs := StoredImport{Name: "v.json.gz", SHA256: digestOf("v"), Imp: vimp}
	other := stored(t, "proxy:p", "a.json.gz", anth)
	noAgent := laptop(hostA, "alice-mbp")
	noAgent.Agents = nil
	p = params(t, noAgent)
	if a := observed(Join(p, []StoredImport{other, vs})); len(a) != 1 {
		t.Fatalf("a plane with no map row explained traffic: %+v", a)
	}
	p.Map = []MapRow{{Client: "plane:ci", Host: hostA}}
	if a := observed(Join(p, []StoredImport{other, vs})); len(a) != 0 {
		t.Fatalf("a mapped plane did not explain anthropic: %+v", a)
	}
	if a := observed(Join(p, []StoredImport{stored(t, "proxy:p", "a.json.gz", mist), vs})); len(a) != 1 {
		t.Fatalf("an anthropic VEIL call explained mistral: %+v", a)
	}
}

func TestMS040StaleHostNotEvaluated(t *testing.T) {
	csv := prox([4]string{iso(10, 0, 5), "10.20.1.5", "alice-mbp", "api.deepseek.com"})
	h := laptop(hostA, "alice-mbp")
	h.CollectedAt = testNow.Add(-40 * 24 * time.Hour)
	res := Join(params(t, h), []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)})
	if len(observed(res)) != 0 {
		t.Fatal("a stale host's traffic became an observation")
	}
	said := false
	for _, s := range res.Sources {
		for _, n := range s.Notices {
			said = said || strings.Contains(n.Message, "not evaluated") && strings.Contains(n.Message, string(hostA))
		}
	}
	if !said {
		t.Error("the stale host is not reported")
	}
}

func TestNetworkInformationalUseMakesNoRecord(t *testing.T) {
	for name, dest := range map[string]string{"chat": "chatgpt.com", "hub": "huggingface.co", "shared": "openrouter.ai", "none": "github.com"} {
		csv := prox([4]string{iso(10, 0, 5), "10.20.4.4", "-", dest})
		res := Join(params(t), []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)})
		if a := observed(res); len(a) != 0 {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

func TestNetworkStaleSourceLeftOut(t *testing.T) {
	old := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC).Format(time.RFC3339)
	csv := prox([4]string{old, "10.20.4.4", "-", "api.deepseek.com"})
	p := params(t)
	p.WindowDays = 90
	res := Join(p, []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)})
	if len(res.Sources) != 1 || !res.Sources[0].Stale || len(res.Sources[0].Records) != 0 {
		t.Fatalf("a stale source: %+v", res.Sources)
	}
}

func TestParseMap(t *testing.T) {
	rows, notes, err := ParseMap([]byte("client,host\naddr:10.20.1.5," + string(hostA) + "\nname:Alice," + string(hostB) + "\nbad," + string(hostA) +
		"\naddr:010.1.1.1," + string(hostA) + "\nname:dup," + string(hostA) + "\nname:dup," + string(hostB) + "\nplane:ci,not-an-id\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]model.ID{}
	for _, r := range rows {
		got[r.Client] = r.Host
	}
	if len(got) != 2 || got["addr:10.20.1.5"] != hostA || got["name:alice"] != hostB {
		t.Fatalf("rows %v", got)
	}
	if len(notes) != 2 {
		t.Errorf("notes %v", notes)
	}
	if _, _, err := ParseMap([]byte("a,b\n")); err == nil {
		t.Error("a wrong header was accepted")
	}
}
