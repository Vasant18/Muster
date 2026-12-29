package network

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/Vasant18/muster/internal/model"
)

func lowered(t *testing.T, f func(l *limits)) {
	t.Helper()
	old := lim
	t.Cleanup(func() { lim = old })
	f(&lim)
}

func jsonDNS(client, query, rcode string, h, m, s int) string {
	return fmt.Sprintf(`{"ts":%d,"id.orig_h":%q,"query":%q,"rcode_name":%q}`+"\n", time2027(h, m, s).Unix(), client, query, rcode)
}

func TestNetworkURLPathNeverStored(t *testing.T) {
	csv := "time,cip,url,action\n" +
		iso(10, 0, 0) + ",10.20.1.5,https://user:hunter2pw@api.openai.com:8443/v1/secretpath?token=qq9zz,allowed\n" +
		iso(10, 0, 1) + ",10.20.1.5,http://10.1.1.1/v1/chat,allowed\n" +
		iso(10, 0, 2) + ",10.20.1.5,[2001:db8::1]:443/x,allowed\n"
	o := opts(t, "proxy:p")
	o.TZ = time2027(0, 0, 0).Location()
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, csv)}, o)
	enc, err := Encode(imp)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := Decode(enc)
	b, _ := marshal(raw)
	for _, bad := range []string{"hunter2pw", "secretpath", "token", "qq9zz", "8443", "10.1.1.1", "/v1", "user:"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("the stored import holds %q", bad)
		}
	}
	if u := usageOf(imp, "addr:10.20.1.5", "openai-api", ViaProxy); u == nil || u.Events != 1 {
		t.Errorf("the host of the URL was not read: %+v", u)
	}
}

func TestNetworkLimitsRefused(t *testing.T) {
	three := dnsTSV(
		[6]string{epoch(10, 0, 0), "10.20.1.1", "api.openai.com", "NOERROR", "-", "-"},
		[6]string{epoch(10, 0, 1), "10.20.1.2", "api.openai.com", "NOERROR", "-", "-"},
		[6]string{epoch(10, 0, 2), "10.20.1.3", "api.openai.com", "NOERROR", "-", "-"})
	cases := map[string]struct {
		set    func(l *limits)
		file   File
		source string
	}{
		"clients":   {func(l *limits) { l.clients = 2 }, textFile(ZeekDNS, three), "zeek:z"},
		"usage":     {func(l *limits) { l.usage = 2 }, textFile(ZeekDNS, three), "zeek:z"},
		"lines":     {func(l *limits) { l.lines = 5 }, textFile(ZeekDNS, three), "zeek:z"},
		"file":      {func(l *limits) { l.fileBytes = 100 }, textFile(ZeekDNS, three), "zeek:z"},
		"expanded":  {func(l *limits) { l.expanded = 100 }, textFile(ZeekDNS, three), "zeek:z"},
		"set bytes": {func(l *limits) { l.setBytes = 100 }, textFile(ZeekDNS, three), "zeek:z"},
		"governed":  {func(l *limits) { l.governed = 1 }, textFile(VeilAudit, veilLineJSON("forwarded", 10, 0, 0, `,"agent":"a"`)+veilLineJSON("forwarded", 10, 0, 1, `,"agent":"b"`)), "veil:p"},
		"remember": {func(l *limits) { l.remembered = 1 }, textFile(ZeekDNS, dnsTSV(
			[6]string{epoch(10, 0, 0), "10.20.1.1", "api.openai.com", "NOERROR", "160.79.104.10,160.79.104.11", "300,300"})), "zeek:z"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			lowered(t, c.set)
			files := []File{c.file}
			if name == "remember" {
				files = append(files, textFile(ZeekConn, connTSV([5]string{epoch(10, 0, 5), "160.79.104.10", "1", "1"})))
			}
			re := refusedWith(t, files, opts(t, c.source), CodeTooLarge)
			if !strings.ContainsAny(re.Reason, "0123456789") {
				t.Errorf("the refusal gives no count: %s", re.Reason)
			}
		})
	}
	lowered(t, func(l *limits) { l.files = 1 })
	refusedWith(t, []File{textFile(ZeekDNS, three), memFile(ZeekDNS, "b", []byte(three+"\n"))}, opts(t, "zeek:z"), CodeTooLarge)
}

func TestNetworkDecompressionBombRefused(t *testing.T) {
	lowered(t, func(l *limits) { l.expansionAfter = 1 << 16 })
	body := append([]byte(fmt.Sprintf(tsvHead, "dns", dnsFields)), strings.Repeat("a,b\n", 2<<20)...)
	re := refusedWith(t, []File{memFile(ZeekDNS, "bomb.gz", gz(t, body))}, opts(t, "zeek:z"), CodeTooLarge)
	if !strings.Contains(re.Reason, "expands more than") {
		t.Errorf("%s", re.Reason)
	}
	// members: more than the limit
	var many bytes.Buffer
	for i := 0; i < 20; i++ {
		many.Write(gz(t, []byte("#fields\tts\n")))
	}
	refusedWith(t, []File{memFile(ZeekDNS, "many.gz", many.Bytes())}, opts(t, "zeek:z"), CodeTooLarge)
}

func TestNetworkMalformedRefused(t *testing.T) {
	cases := map[string]struct {
		data []byte
		code string
	}{
		"zip":      {[]byte("PK\x03\x04" + strings.Repeat("x", 64)), CodeNotAnExport},
		"tar":      {append(bytes.Repeat([]byte{'a'}, 257), []byte("ustar\x0000")...), CodeNotAnExport},
		"xz":       {[]byte("\xfd7zXZ\x00" + strings.Repeat("x", 64)), CodeNotAnExport},
		"bz2":      {[]byte("BZh91AY&SY" + strings.Repeat("x", 64)), CodeNotAnExport},
		"zstd":     {[]byte("\x28\xb5\x2f\xfd" + strings.Repeat("x", 64)), CodeNotAnExport},
		"html":     {[]byte("<!DOCTYPE html><html><body>403</body></html>"), CodeNotAnExport},
		"utf16":    {[]byte("\xff\xfe#\x00f\x00i\x00"), CodeEncoding},
		"nul":      {append([]byte("#fields\tts\n"), 0, 0, 0), CodeEncoding},
		"empty":    {nil, CodeMissingField},
		"bad gzip": {append([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0}, bytes.Repeat([]byte{0xff}, 40)...), CodeMalformed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := Read([]File{memFile(ZeekDNS, name, c.data)}, opts(t, "zeek:z"))
			re, ok := err.(*RefusedError)
			if !ok || re.File == "" && c.code != CodeMissingField {
				t.Fatalf("want a refusal, got %v", err)
			}
			if re.Code != c.code && !(c.code == CodeMalformed && re.Code == CodeTooLarge) && !(name == "empty") {
				t.Errorf("code %s, want %s (%s)", re.Code, c.code, re.Reason)
			}
		})
	}
}

func TestNetworkBadRowsDropped(t *testing.T) {
	good := jsonDNS("10.20.1.5", "api.openai.com", "NOERROR", 10, 0, 0)
	content := good + good + good +
		"not json\n" +
		`{"ts":"x","id.orig_h":"10.20.1.5","query":"api.openai.com"}` + "\n" +
		`{"ts":` + fmt.Sprint(time2027(10, 0, 0).Unix()) + `,"id.orig_h":"10.20.1.5%eth0","query":"api.openai.com"}` + "\n" +
		`{"ts":` + fmt.Sprint(time2027(10, 0, 0).Unix()) + `,"id.orig_h":"192.168.9.9","query":"api.openai.com"}` + "\n" +
		`{"ts":` + fmt.Sprint(time2027(10, 0, 0).Unix()) + `,"id.orig_h":"10.20.1.5","query":"a b.example"}` + "\n" +
		`{"ts":` + fmt.Sprint(time2027(10, 0, 0).Unix()) + `,"query":"api.openai.com"}` + "\n"
	o := opts(t, "zeek:z")
	o.FilterScope = true
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, content)}, o)
	d := imp.Files[0].Dropped
	for _, reason := range []string{DropBadJSON, DropBadTime, DropBadAddress, DropOutOfScope} {
		if d[reason] == 0 {
			t.Errorf("no %s drop in %v", reason, d)
		}
	}
	if u := usageOf(imp, "addr:10.20.1.5", "openai-api", ViaDNS); u == nil || u.Events != 3 {
		t.Errorf("the good rows were not read around the bad ones: %+v", u)
	}
	if imp.Counts.NamesNotInList != 1 {
		t.Errorf("a bad name still counts as a name that is not on the list: %d", imp.Counts.NamesNotInList)
	}
	if _, cl := clientByKey(imp, "addr:192.168.9.9"); cl != nil {
		t.Error("an out-of-scope client was kept")
	}
}

func TestNetworkHostileStringsEscaped(t *testing.T) {
	hostile := []string{"\x1b[31mred", "a\u202eb", "braille\u2800", "tab\tname", "line\rbreak", "../../etc/passwd", "name with space", "\u0430pi", strings.Repeat("a", 300)}
	var b strings.Builder
	b.WriteString("time,cip,devicehostname,host,login,ua,action\n")
	for i, h := range hostile {
		fmt.Fprintf(&b, "%s,10.20.1.%d,%s,api.openai.com,%s,%s,allowed\n", iso(10, 0, i), i+1, csvQuote("x"+h), csvQuote("u"+h), csvQuote(h+"/1.0"))
	}
	o := opts(t, "proxy:p")
	o.TZ = time2027(0, 0, 0).Location()
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, b.String())}, o)
	enc, err := Encode(imp)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(enc)
	if err != nil {
		t.Fatalf("the stored import does not read back: %v", err)
	}
	for _, c := range back.Clients {
		for _, s := range []string{c.Key, c.Label, c.Users.User} {
			for _, r := range s {
				if r > 0x7e || unicode.IsControl(r) || r == ' ' {
					t.Errorf("client %q holds %q", c.Key, s)
				}
			}
		}
		for _, p := range c.UAProducts {
			if !productRe.MatchString(p.Product) {
				t.Errorf("user agent token %q", p.Product)
			}
		}
		if c.Kind == ClientInvalid && c.Label != "" {
			t.Errorf("an invalid client keeps its text: %q", c.Label)
		}
	}
	raw, _ := marshal(back)
	for _, bad := range []string{"\x1b", "etc/passwd", "31m", "u001b"} {
		if strings.Contains(string(raw), bad) {
			i := strings.Index(string(raw), bad)
			t.Errorf("stored import holds %q: %s", bad, raw[max(0, i-15):i+15])
		}
	}
}

func TestNetworkFutureTimeDropped(t *testing.T) {
	future := fmt.Sprintf(`{"ts":%d,"id.orig_h":"10.20.1.5","query":"api.openai.com"}`+"\n", testNow.Add(72*3600*time.Second).Unix())
	old := `{"ts":1000000000,"id.orig_h":"10.20.1.5","query":"api.openai.com"}` + "\n"
	nan := `{"ts":-5,"id.orig_h":"10.20.1.5","query":"api.openai.com"}` + "\n"
	good := jsonDNS("10.20.1.5", "api.openai.com", "NOERROR", 10, 0, 0)
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, strings.Repeat(good, 300)+future+old+nan)}, opts(t, "zeek:z"))
	if imp.Files[0].Dropped[DropFutureTime] != 1 || imp.Files[0].Dropped[DropBadTime] != 2 {
		t.Errorf("dropped %v", imp.Files[0].Dropped)
	}
	if imp.Window.End.After(testNow) || imp.Window.Start.Year() < 2015 {
		t.Errorf("a dropped time widened the window: %+v", imp.Window)
	}
}

func TestNetworkClockFaultRefused(t *testing.T) {
	future := fmt.Sprintf(`{"ts":%d,"id.orig_h":"10.20.1.5","query":"api.openai.com"}`+"\n", testNow.Add(72*3600*time.Second).Unix())
	good := jsonDNS("10.20.1.5", "api.openai.com", "NOERROR", 10, 0, 0)
	refusedWith(t, []File{textFile(ZeekDNS, strings.Repeat(good, 50)+strings.Repeat(future, 2))}, opts(t, "zeek:z"), CodeClockFault)
}

func TestNetworkAddressForms(t *testing.T) {
	same := []string{"2001:db8:20::1", "2001:0DB8:20:0:0:0:0:1", "2001:db8:20:0::1", "2001:DB8:20::0001"}
	for _, a := range same {
		got, ok := ParseAddr(a)
		if !ok || got.String() != "2001:db8:20::1" {
			t.Errorf("%s -> %v %v", a, got, ok)
		}
	}
	if got, ok := ParseAddr("::ffff:10.20.1.3"); !ok || got.String() != "10.20.1.3" {
		t.Errorf("mapped: %v %v", got, ok)
	}
	for _, bad := range []string{"fe80::1%eth0", "010.1.1.1", "10.1.1.1:443", "[2001:db8::1]", "10.1.1.0/24", "example.org", "0.0.0.0", "::", "224.0.0.1", "127.0.0.1", "::1", "10.1.1", "1.2.3.4.5", "", " 10.1.1.1"} {
		if got, ok := ParseAddr(bad); ok {
			t.Errorf("%q parsed as %v", bad, got)
		}
	}
	var rows [][6]string
	for i, a := range same {
		rows = append(rows, [6]string{epoch(10, 0, i), a, "api.openai.com", "NOERROR", "-", "-"})
	}
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, dnsTSV(rows...))}, opts(t, "zeek:z"))
	if len(imp.Clients) != 1 || imp.Clients[0].Key != "addr:2001:db8:20::1" {
		t.Errorf("every spelling is one client: %+v", imp.Clients)
	}
	for _, a := range []string{"fe80::1", "169.254.1.1", "0.0.0.0"} {
		if ad, ok := ParseAddr(a); ok && UsableAsEvidence(ad) {
			t.Errorf("%s is usable as evidence", a)
		}
	}
}

func TestNetworkNXDomainIsNotTraffic(t *testing.T) {
	dns := dnsTSV([6]string{epoch(10, 0, 0), "10.20.4.4", "api.deepseek.com", "NXDOMAIN", "-", "-"})
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, dns)}, opts(t, "zeek:z"))
	if u := usageOf(imp, "addr:10.20.4.4", "deepseek-api", ViaDNS); u == nil || u.Events != 0 || u.NXDomain != 1 {
		t.Fatalf("%+v", u)
	}
	p := params(t)
	if a := observed(Join(p, []StoredImport{{Name: "a.json.gz", SHA256: digestOf("a"), Imp: imp}})); len(a) != 0 {
		t.Fatalf("an NXDOMAIN answer became an observation: %v", a)
	}
}

func TestVeilAuditPlaneNeedsMap(t *testing.T) {
	vl := veilLineJSON("forwarded", 10, 0, 0, `,"format":"anthropic","agent":"ci-bot"`)
	imp, _ := mustRead(t, []File{textFile(VeilAudit, vl)}, opts(t, "veil:ci"))
	v := StoredImport{Name: "v.json.gz", SHA256: digestOf("v"), Imp: imp}
	anth := stored(t, "proxy:p", "a.json.gz", prox([4]string{iso(10, 0, 5), "10.20.4.4", "-", "api.anthropic.com"}))
	res := Join(params(t), []StoredImport{anth, v})
	if len(observed(res)) != 1 {
		t.Fatalf("a plane with no map row explained traffic")
	}
	reported := false
	for _, s := range res.Sources {
		for _, n := range s.Notices {
			reported = reported || strings.Contains(n.Message, "plane:ci") && strings.Contains(n.Message, "no row of network-clients.csv")
		}
	}
	if !reported {
		t.Error("the unmapped plane is not reported")
	}
}

func TestVeilAuditAgentNeedsRegistryEntry(t *testing.T) {
	vl := veilLineJSON("forwarded", 10, 0, 0, `,"format":"anthropic","agent":"claude-code"`)
	imp, _ := mustRead(t, []File{textFile(VeilAudit, vl)}, opts(t, "veil:ci"))
	v := StoredImport{Name: "v.json.gz", SHA256: digestOf("v"), Imp: imp}
	h := laptop(hostA, "alice-mbp")
	p := params(t, h)
	p.Map = []MapRow{{Client: "plane:ci", Host: hostA}}
	res := Join(p, []StoredImport{v})
	// the name "claude-code" matches an agent on the host, and is still not joined to it
	if at := res.Attached[h.Agents[0].ID]; at != nil {
		t.Fatalf("an agent name joined to a census agent: %+v", at)
	}
	for _, r := range res.Sources[0].Records {
		if a, ok := r.(*model.Agent); ok {
			t.Errorf("a governed agent name made a record: %+v", a)
		}
	}
}

func FuzzZeekTSV(f *testing.F) {
	f.Add(dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.openai.com", "NOERROR", "160.79.104.10", "300"}))
	f.Add(connTSV([5]string{epoch(10, 0, 0), "160.79.104.10", "1", "1"}))
	f.Add("#separator \\x2c\n#fields,ts\n1,2\n#close\n")
	f.Add(fmt.Sprintf(tsvHead, "dns", strings.Repeat("a\t", 1000)))
	fuzzRead(f, ZeekDNS, "zeek:z")
}

func FuzzZeekJSON(f *testing.F) {
	f.Add(jsonDNS("10.20.1.5", "api.openai.com", "NOERROR", 10, 0, 0))
	f.Add(`{"ts":1.5,"id":{"orig_h":"10.20.1.5"},"query":"api.openai.com","answers":["a"]}` + "\n")
	f.Add(strings.Repeat(`{"a":`, 200) + "1" + strings.Repeat("}", 200) + "\n")
	f.Add(`{"query":"x","query":"y"}` + "\n")
	fuzzRead(f, ZeekDNS, "zeek:z")
}

func FuzzProxyCSV(f *testing.F) {
	f.Add(zscaler(`Fri Jan  7 10:00:00 2027,10.20.1.5,alice-mbp,api.anthropic.com,api.anthropic.com/v1,1,2,a@b.c,ua/1,Allowed`))
	f.Add("time,cip,host\n" + iso(10, 0, 0) + ",10.20.1.5,=cmd|' /C calc'!A0\n")
	f.Add("time,time,cip\n\"a\n")
	f.Add("\"=x\",cip,host\n1,2,3\n")
	fuzzRead(f, ProxyCSV, "proxy:p")
}

func FuzzVeilAudit(f *testing.F) {
	f.Add(veilLineJSON("forwarded", 10, 0, 0, `,"format":"anthropic","model":"m","findings":[{"kind":"email","count":2}]`))
	f.Add(`{"ts_ms":1,"action":"x","findings":` + strings.Repeat("[", 500) + "\n")
	f.Add(`{"ts_ms":"1","action":7}` + "\n")
	fuzzRead(f, VeilAudit, "veil:p")
}

func fuzzRead(f *testing.F, kind Kind, source string) {
	f.Fuzz(func(t *testing.T, data string) {
		lowered(t, func(l *limits) { l.lines, l.clients, l.usage, l.remembered = 2000, 200, 400, 400 })
		o := opts(t, source)
		o.TZ = time2027(0, 0, 0).Location()
		o.Partial = true
		imp, _, err := Read([]File{textFile(kind, data)}, o)
		if err != nil {
			if _, ok := err.(*RefusedError); !ok {
				t.Fatalf("an error that is not a refusal: %v", err)
			}
			return
		}
		if _, err := Encode(imp); err != nil {
			t.Fatalf("an import that was read does not encode: %v", err)
		}
	})
}

func FuzzGzipStream(f *testing.F) {
	f.Add(gz(f, []byte(dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.openai.com", "NOERROR", "-", "-"}))))
	f.Add([]byte{0x1f, 0x8b, 8, 0})
	f.Add(append(gz(f, []byte("#fields\tts\n")), gz(f, []byte("x"))...))
	f.Fuzz(func(t *testing.T, data []byte) {
		lowered(t, func(l *limits) { l.expansionAfter, l.expanded = 1<<12, 1<<20 })
		o := opts(t, "zeek:z")
		o.Partial = true
		_, _, err := Read([]File{memFile(ZeekDNS, "f.gz", data)}, o)
		if err != nil {
			if _, ok := err.(*RefusedError); !ok {
				t.Fatalf("an error that is not a refusal: %v", err)
			}
		}
	})
}

func FuzzAddressParse(f *testing.F) {
	for _, s := range []string{"10.20.1.5", "2001:db8::1", "::ffff:1.2.3.4", "fe80::1%eth0", "010.1.1.1", "[::1]:80", "1.2.3.4:5", "", "\x00", "1.2.3.4/8"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, ok := ParseAddr(SplitHostPort(s))
		if ok && (a.Zone() != "" || a.Is4In6() || !a.IsValid()) {
			t.Fatalf("%q parsed to %v", s, a)
		}
		if b, ok2 := ParseAddr(a.String()); ok && (!ok2 || b != a) {
			t.Fatalf("%q does not survive its own form", s)
		}
	})
}

// csvQuote writes a CSV cell the way a spreadsheet would, with the text as it is.
func csvQuote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func TestNetworkNoScopeRefusedByReader(t *testing.T) {
	o := opts(t, "zeek:z")
	o.Scope = Scope{}
	refusedWith(t, []File{textFile(ZeekDNS, dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.openai.com", "NOERROR", "-", "-"}))}, o, CodeNoScope)
}

func TestNetworkCoversMargin(t *testing.T) {
	body := proxyBody(iso(10, 0, 0), iso(11, 0, 0))
	at := func(from, to time.Time) (*Import, error) {
		o := opts(t, "proxy:p")
		o.TZ = time.UTC
		o.Covers = &Window{Start: from, End: to}
		imp, _, err := Read([]File{textFile(ProxyCSV, body)}, o)
		return imp, err
	}
	if _, err := at(time2027(10, 0, 0), time2027(11, 5, 0)); err != nil {
		t.Errorf("rows that end 5 minutes before the stated end are complete: %v", err)
	}
	if _, err := at(time2027(9, 55, 0), time2027(11, 0, 0)); err != nil {
		t.Errorf("rows that start 5 minutes after the stated start are complete: %v", err)
	}
	for name, w := range map[string][2]time.Time{"ends early": {time2027(10, 0, 0), time2027(11, 15, 0)}, "starts late": {time2027(9, 45, 0), time2027(11, 0, 0)}} {
		if _, err := at(w[0], w[1]); err == nil || !strings.Contains(err.Error(), "partial") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := at(time2027(12, 0, 0), time2027(11, 0, 0)); err == nil {
		t.Error("a window that starts after it ends was accepted")
	}
	if _, err := at(time2027(10, 0, 0), testNow.Add(time.Hour)); err == nil {
		t.Error("a window in the future was accepted")
	}
}

func proxyBody(times ...string) string {
	var rows [][4]string
	for _, tm := range times {
		rows = append(rows, [4]string{tm, "10.20.1.5", "-", "api.openai.com"})
	}
	return prox(rows...)
}

func TestNetworkSecretShapedStringsNotStored(t *testing.T) {
	tok := "ghp_" + strings.Repeat("a1B2", 9)
	csv := "time,cip,devicehostname,host,login,ua,action\n" +
		iso(10, 0, 0) + ",10.20.1.5," + tok + ",api.openai.com," + tok + "," + tok + "/1.0,allowed\n" +
		iso(10, 0, 1) + ",10.20.1.6,plain-host,api.openai.com,alice," + "curl/8.4,allowed\n"
	o := opts(t, "proxy:p")
	o.TZ = time.UTC
	o.IsSecretLike = func(s string) bool { return strings.Contains(s, "ghp_") }
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, csv)}, o)
	enc, err := Encode(imp)
	if err != nil {
		t.Fatal(err)
	}
	back, _ := Decode(enc)
	b, _ := marshal(back)
	if strings.Contains(string(b), "ghp_") || strings.Contains(string(b), "a1B2") {
		t.Errorf("a token-shaped string was stored: %s", b)
	}
	if _, cl := clientByKey(imp, "name:plain-host"); cl == nil || cl.Users.User != "alice" || len(cl.UAProducts) != 1 {
		t.Errorf("a plain client lost what it had: %+v", cl)
	}
	vl := veilLineJSON("forwarded", 10, 0, 0, `,"model":"`+tok+`","agent":"`+tok+`","kind":"mcp","server":"`+tok+`"`)
	vo := opts(t, "veil:p")
	vo.IsSecretLike = o.IsSecretLike
	vimp, _ := mustRead(t, []File{textFile(VeilAudit, vl)}, vo)
	vb, _ := marshal(vimp)
	if strings.Contains(string(vb), "ghp_") {
		t.Errorf("a token-shaped model, agent or server name was stored: %s", vb)
	}
}
