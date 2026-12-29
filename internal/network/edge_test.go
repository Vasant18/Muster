package network

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/model"
)

func proxOpts(t testing.TB, mod ...func(*Options)) Options {
	o := opts(t, "proxy:p")
	o.TZ = time.UTC
	for _, m := range mod {
		m(&o)
	}
	return o
}

func TestNetworkFilterScopeStillNeedsOneRowInScope(t *testing.T) {
	csv := prox(deepseek("192.168.9.9", "-"), deepseek("192.168.9.8", "-"))
	refusedWith(t, []File{textFile(ProxyCSV, csv)}, proxOpts(t, func(o *Options) { o.FilterScope = true }), CodeWrongTenant)
}

func TestNetworkNamesAreScopedAtADotBoundary(t *testing.T) {
	csv := prox(
		deepseek("-", "bob.corp.acme.example"),
		deepseek("-", "alice.xcorp.acme.example"),
		deepseek("-", "carol.other.example"),
		deepseek("-", "corp.acme.example"),
	)
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, csv)}, proxOpts(t, func(o *Options) { o.FilterScope = true }))
	if n := imp.Counts.Dropped[DropOutOfScope]; n != 2 {
		t.Errorf("%d rows dropped as out of scope, want 2", n)
	}
	for _, c := range imp.Clients {
		if strings.Contains(c.Key, "xcorp") || strings.Contains(c.Key, "other.example") {
			t.Errorf("a name outside the scope is a client: %s", c.Key)
		}
	}
	if len(imp.Clients) != 2 {
		t.Errorf("clients %+v", imp.Clients)
	}
}

func TestNetworkStatedWindowMustBeSane(t *testing.T) {
	csv := prox(deepseek("10.20.1.5", "-"))
	for name, w := range map[string]*Window{
		"starts after it ends": {Start: timeDate(2027, 1, 7, 12, 0, 0), End: timeDate(2027, 1, 7, 10, 0, 0)},
		"ends in the future":   {Start: timeDate(2027, 1, 7, 0, 0, 0), End: testNow.Add(time.Hour)},
	} {
		w := w
		o := proxOpts(t, func(o *Options) { o.Covers = w })
		if e := refusedWith(t, []File{textFile(ProxyCSV, csv)}, o, CodeBadWindow); e == nil {
			t.Errorf("%s: not refused", name)
		}
	}
}

func TestNetworkMostlyUnreadableRefused(t *testing.T) {
	good := jsonDNS("10.20.1.5", "api.anthropic.com", "NOERROR", 10, 0, 1)
	content := "{not json\n{still not\n[1,2\n" + good
	refusedWith(t, []File{textFile(ZeekDNS, content)}, opts(t, "zeek:z"), CodeMostlyUnread)
}

func TestNetworkSameFileTwiceRefused(t *testing.T) {
	d := dnsTSV([6]string{epoch(10, 0, 1), "10.20.1.5", "api.anthropic.com", "NOERROR", "-", "300"})
	refusedWith(t, []File{textFile(ZeekDNS, d), memFile(ZeekDNS, "again.log", []byte(d))}, opts(t, "zeek:z"), CodeUsage)
}

func TestNetworkUTF16WithoutNULRefused(t *testing.T) {
	data := append([]byte{0xFF, 0xFE}, []byte("time,cip,host\n"+iso(10, 0, 0)+",10.20.1.5,api.openai.com\n")...)
	refusedWith(t, []File{memFile(ProxyCSV, "p.csv", data)}, proxOpts(t), CodeEncoding)
}

func TestNetworkDecodeChecksTheFields(t *testing.T) {
	imp := sampleImport(t)
	enc, _ := Encode(imp)
	zr, _ := gzip.NewReader(bytes.NewReader(enc))
	var raw bytes.Buffer
	raw.ReadFrom(zr)
	for name, c := range map[string][2]string{
		"source":          {`"source":"zeek:edge"`, `"source":"zeek:bad name"`},
		"partial flag":    {`"partial":false`, `"partial":true`},
		"unknown field":   {`"tenant":"acme"`, `"tenant":"acme","extra":1`},
		"kind for source": {`"kinds":["zeek-dns"]`, `"kinds":["proxy-csv"]`},
	} {
		s := strings.Replace(raw.String(), c[0], c[1], 1)
		if s == raw.String() {
			t.Fatalf("%s: %q is not in the stored import", name, c[0])
		}
		if _, err := Decode(gz(t, []byte(s))); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

// oldAndNew is a source with a row too old for the window and one inside it.
func oldAndNew(t testing.TB) StoredImport {
	old := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).Format(time.RFC3339)
	return stored(t, "proxy:p", "a.json.gz", prox([4]string{old, "10.20.4.4", "-", "api.deepseek.com"}, deepseek("10.20.4.5", "-")))
}

func TestNetworkWindowCutsRowsOfALiveSource(t *testing.T) {
	a := observed(Join(params(t), []StoredImport{oldAndNew(t)}))
	if len(a) != 1 || a[0].Name.Raw() != "10.20.4.5" {
		t.Fatalf("a row older than the window became an observation: %+v", a)
	}
}

func TestNetworkSourceRecordOnlyForImportsInTheWindow(t *testing.T) {
	old := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).Format(time.RFC3339)
	first := stored(t, "proxy:p", "a.json.gz", prox([4]string{old, "10.20.4.4", "-", "api.deepseek.com"}))
	later := stored(t, "proxy:p", "b.json.gz", prox(deepseek("10.20.4.5", "-")))
	res := Join(params(t), []StoredImport{first, later})
	n := 0
	for _, r := range res.Sources[0].Records {
		if _, ok := r.(*model.Source); ok {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d Source records, want one for the import inside the window", n)
	}
}

func TestNetworkGovernedRowsOlderThanTheWindowAreLeftOut(t *testing.T) {
	line := func(ts time.Time) string {
		return fmt.Sprintf(`{"ts_ms":%d,"action":"forwarded","format":"anthropic","model":"m"}`+"\n", ts.UnixMilli())
	}
	old := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	content := line(old) + line(time2027(10, 0, 0)) + line(time2027(10, 0, 1))
	imp, _ := mustRead(t, []File{textFile(VeilAudit, content)}, opts(t, "veil:ci"))
	p := params(t)
	p.Map = nil
	res := Join(p, []StoredImport{{Name: "v.json.gz", SHA256: digestOf("v"), Imp: imp}})
	found := false
	for _, s := range res.Sources {
		for _, n := range s.Notices {
			if strings.Contains(n.Message, "VEIL plane:ci: 2 call(s)") {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("the VEIL count is not the two calls inside the window: %+v", res.Sources)
	}
}

func TestNetworkSourceTimeNeverPassesNow(t *testing.T) {
	p := params(t)
	p.Now = testNow.Add(-48 * time.Hour)
	res := Join(p, []StoredImport{stored(t, "proxy:p", "a.json.gz", prox(deepseek("10.20.4.4", "-")))})
	if len(res.Sources) != 1 || res.Sources[0].CollectedAt.After(p.Now) {
		t.Fatalf("a source dated after now: %+v", res.Sources)
	}
}

func TestNetworkAddressEvidenceAlsoLimitedBeforeTheCollection(t *testing.T) {
	csv := prox(deepseek("10.20.1.5", "-"))
	si := []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)}
	h := laptop(hostA, "alice-mbp", "10.20.1.5")
	h.CollectedAt = testNow.Add(5 * 24 * time.Hour)
	a := observed(Join(params(t, h), si))
	if len(a) != 1 || a[0].Host != "" || !strings.Contains(mode(a[0], model.ModeNetMatchDetail), "out of date") {
		t.Fatalf("a host collected days after the traffic matched by address: %+v", a)
	}
}

func TestNetworkMapRowForAHostThatWasNotCollected(t *testing.T) {
	p := params(t, laptop(hostA, "alice-mbp"))
	p.Map = []MapRow{{Client: "addr:10.20.4.4", Host: hostB}}
	a := observed(Join(p, []StoredImport{stored(t, "proxy:p", "a.json.gz", prox(deepseek("10.20.4.4", "-")))}))
	if len(a) != 1 || a[0].Host != "" {
		t.Fatalf("a map row for an unknown host: %+v", a)
	}
}

func TestNetworkLinkLocalHostAddressIsNoEvidence(t *testing.T) {
	scope, err := NewScope([]string{"169.254.0.0/16"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	csv := prox(deepseek("169.254.7.7", "-"))
	si := stored(t, "proxy:p", "a.json.gz", csv, func(o *Options) { o.Scope = scope })
	p := params(t, laptop(hostA, "alice-mbp", "169.254.7.7"))
	p.Scope = scope
	a := observed(Join(p, []StoredImport{si}))
	if len(a) != 1 || a[0].Host != "" {
		t.Fatalf("a link-local address matched a host: %+v", a)
	}
}

func TestNetworkAgentsOfOtherKindsDoNotExplain(t *testing.T) {
	csv := prox([4]string{iso(10, 0, 5), "10.20.1.5", "alice-mbp", "api.anthropic.com"})
	for _, kind := range []model.AgentKind{model.ObservedClient, model.SaaSAgent} {
		h := laptop(hostA, "alice-mbp")
		h.Agents = []AgentFact{{ID: model.AgentID("acme", hostA, "claude-code", "x", "user"), Tool: "claude-code", Kind: kind}}
		res := Join(params(t, h), []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)})
		if len(observed(res)) != 1 || len(res.Attached) != 0 {
			t.Errorf("%s explains traffic: %+v", kind, res)
		}
	}
}

func TestNetworkSharedEntryIsNotExplainedByAGenericAgent(t *testing.T) {
	h := laptop(hostA, "alice-mbp")
	h.Agents = []AgentFact{{ID: model.AgentID("acme", hostA, "langgraph", "alice", "user"), Tool: "langgraph", Kind: model.FrameworkApp}}
	csv := prox([4]string{iso(10, 0, 5), "10.20.1.5", "alice-mbp", "openrouter.ai"})
	res := Join(params(t, h), []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)})
	if len(res.Attached) != 0 {
		t.Fatalf("a name other services share was attached to an agent: %+v", res.Attached)
	}
}

func TestNetworkChatTrafficIsNotListedInTheRecord(t *testing.T) {
	csv := prox(deepseek("10.20.4.4", "-"), [4]string{iso(10, 0, 6), "10.20.4.4", "-", "chatgpt.com"})
	a := observed(Join(params(t), []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)}))
	if len(a) != 1 || strings.Contains(mode(a[0], model.ModeNetEntries), "chatgpt") {
		t.Fatalf("a person's chat is in the record: %+v", a)
	}
}

func TestNetworkTwoUsersOnOneClientAreMany(t *testing.T) {
	csv := "time,cip,user,host,action\n" +
		iso(10, 0, 1) + ",10.20.4.4,alice@example.com,api.deepseek.com,allowed\n" +
		iso(10, 0, 2) + ",10.20.4.4,bob@example.com,api.deepseek.com,allowed\n"
	a := observed(Join(params(t), []StoredImport{stored(t, "proxy:p", "a.json.gz", csv)}))
	if len(a) != 1 || mode(a[0], model.ModeNetUsers) != "many" || mode(a[0], model.ModeNetUser) != "" {
		t.Fatalf("two users: %+v", a[0].Modes)
	}
}

func daysCSV(first time.Time, n int, client string) string {
	var b strings.Builder
	b.WriteString("time,cip,devicehostname,host,action\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "%s,%s,%s,api.deepseek.com,allowed\n", first.AddDate(0, 0, i).Format(time.RFC3339), "10.20.4.4", client)
	}
	return b.String()
}

func TestNetworkEvidenceIsCapped(t *testing.T) {
	first := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	// a client that no host matches: the record cites at most maxEvidence rows and says how many it left out
	a := observed(Join(params(t), []StoredImport{stored(t, "proxy:p", "a.json.gz", daysCSV(first, 25, "-"))}))
	if len(a) != 1 || len(a[0].Evidence) != maxEvidence || mode(a[0], model.ModeNetCut) != "5" {
		t.Fatalf("evidence %d, cut %q", len(a[0].Evidence), mode(a[0], model.ModeNetCut))
	}
	// traffic that an agent explains is attached as at most maxAttachRows rows
	h := laptop(hostA, "alice-mbp")
	h.Agents = []AgentFact{{ID: model.AgentID("acme", hostA, "langgraph", "alice", "user"), Tool: "langgraph", Kind: model.FrameworkApp}}
	res := Join(params(t, h), []StoredImport{stored(t, "proxy:p", "a.json.gz", daysCSV(first, 12, "alice-mbp"))})
	if at := res.Attached[h.Agents[0].ID]; at == nil || len(at.Evidence) != maxAttachRows {
		t.Fatalf("attached %+v", at)
	}
}

func TestNetworkSecretShapedFieldNamesAreNotListed(t *testing.T) {
	tok := "ghp_" + strings.Repeat("a1B2", 9)
	secret := func(s string) bool { return strings.Contains(s, "ghp_") }
	zo := opts(t, "zeek:z")
	zo.IsSecretLike = secret
	json := fmt.Sprintf(`{"ts":%d,"id.orig_h":"10.20.1.5","query":"api.openai.com","rcode_name":"NOERROR",%q:1}`+"\n", time2027(10, 0, 0).Unix(), tok)
	tsv := fmt.Sprintf(tsvHead, "dns", dnsFields+"\t"+tok) + epoch(10, 0, 0) + "\tCx1\t10.20.1.5\t5353\t10.20.0.53\t53\tudp\t1\tapi.openai.com\tNOERROR\t-\t-\tF\t1\n#close\t2027-01-07-11-00-00\n"
	po := proxOpts(t, func(o *Options) { o.IsSecretLike = secret })
	cases := map[string]struct {
		files []File
		o     Options
	}{
		"zeek json member": {[]File{textFile(ZeekDNS, json)}, zo},
		"zeek tsv field":   {[]File{textFile(ZeekDNS, tsv)}, zo},
		"proxy header":     {[]File{textFile(ProxyCSV, "time,cip,host,action,"+tok+"\n"+iso(10, 0, 0)+",10.20.1.5,api.openai.com,allowed,x\n")}, po},
	}
	for name, c := range cases {
		imp, _ := mustRead(t, c.files, c.o)
		b, _ := marshal(imp)
		if strings.Contains(string(b), "ghp_") {
			t.Errorf("%s: a token-shaped name is in the import: %s", name, b)
		}
		if len(imp.Files[0].UnreadFields) == 0 {
			t.Errorf("%s: the unread field is not listed at all", name)
		}
	}
}

func TestNetworkKindMustMatchTheSource(t *testing.T) {
	o := proxOpts(t)
	o.Source = "zeek:z"
	refusedWith(t, []File{textFile(ProxyCSV, prox(deepseek("10.20.1.5", "-")))}, o, CodeUsage)
}

func TestNetworkColumnNeedsAHeader(t *testing.T) {
	o := proxOpts(t, func(o *Options) { o.Columns = map[string]string{"user": "nosuchheader"} })
	refusedWith(t, []File{textFile(ProxyCSV, prox(deepseek("10.20.1.5", "-")))}, o, CodeUsage)
}

func TestZeekNXDomainAnswersDoNotJoinConnections(t *testing.T) {
	dns := dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.anthropic.com", "NXDOMAIN", "160.79.104.10", "300"})
	conn := connTSV([5]string{epoch(10, 0, 5), "10.20.1.5", "160.79.104.10", "10", "20"})
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, dns), textFile(ZeekConn, conn)}, opts(t, "zeek:z"))
	if u := usageOf(imp, "addr:10.20.1.5", "anthropic-api", ViaConn); u != nil {
		t.Errorf("an answer to a failed lookup attributed a connection: %+v", u)
	}
}

func TestNetworkSharedAddressIsMarkedInTheImport(t *testing.T) {
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, prox(deepseek("10.20.0.53", "-"), deepseek("10.20.1.5", "-")))}, proxOpts(t))
	if _, c := clientByKey(imp, "addr:10.20.0.53"); c == nil || !c.Shared {
		t.Errorf("shared client: %+v", c)
	}
	if _, c := clientByKey(imp, "addr:10.20.1.5"); c == nil || c.Shared {
		t.Errorf("plain client: %+v", c)
	}
}

func TestNetworkUsersOfOneClientAcrossImportsAreMany(t *testing.T) {
	row := func(user string) string {
		return "time,cip,user,host,action\n" + iso(10, 0, 1) + ",10.20.4.4," + user + ",api.deepseek.com,allowed\n"
	}
	a := observed(Join(params(t), []StoredImport{stored(t, "proxy:p", "a.json.gz", row("alice@example.com")), stored(t, "proxy:p", "b.json.gz", row("bob@example.com"))}))
	if len(a) != 1 || mode(a[0], model.ModeNetUsers) != "many" {
		t.Fatalf("two imports, two users: %+v", a)
	}
}

func TestNetworkEncodeRefusesWhatDecodeWould(t *testing.T) {
	imp := sampleImport(t)
	imp.Tenant = "Not A Slug"
	if _, err := Encode(imp); err == nil {
		t.Error("an import that breaks its format was written")
	}
}

func TestNetworkCapitalsInATokenDoNotHideIt(t *testing.T) {
	key := "AKIA" + strings.Repeat("Q7", 8)
	o := proxOpts(t, func(o *Options) { o.IsSecretLike = func(s string) bool { return strings.Contains(s, "AKIA") } })
	csv := "time,cip,devicehostname,user,host,action\n" + iso(10, 0, 0) + ",10.20.1.5," + key + "," + key + ",api.deepseek.com,allowed\n"
	vl := veilLineJSON("forwarded", 10, 0, 0, `,"agent":"`+key+`"`)
	vo := opts(t, "veil:p")
	vo.IsSecretLike = o.IsSecretLike
	for name, files := range map[string][]File{"proxy": {textFile(ProxyCSV, csv)}, "veil": {textFile(VeilAudit, vl)}} {
		use := o
		if name == "veil" {
			use = vo
		}
		imp, _ := mustRead(t, files, use)
		b, _ := marshal(imp)
		if strings.Contains(strings.ToLower(string(b)), strings.ToLower(key)) {
			t.Errorf("%s: a key with capitals is in the import in lower case: %s", name, b)
		}
	}
}

func TestNetworkColumnWithNoProxyFileRefused(t *testing.T) {
	o := opts(t, "zeek:z")
	o.Columns = map[string]string{"user": "login"}
	d := dnsTSV([6]string{epoch(10, 0, 1), "10.20.1.5", "api.anthropic.com", "NOERROR", "-", "300"})
	refusedWith(t, []File{textFile(ZeekDNS, d)}, o, CodeUsage)
}
