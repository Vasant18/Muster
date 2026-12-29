package network

import (
	"fmt"
	"strings"
	"testing"
)

func TestZeekTSVHeaderBlocks(t *testing.T) {
	// two blocks joined with cat: the second has other columns and another separator
	first := dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.anthropic.com", "NOERROR", "-", "-"})
	second := "#separator \\x2c\n#set_separator,;\n#empty_field,(none)\n#unset_field,?\n#path,dns\n#fields,ts,id.orig_h,query,rcode_name\n" +
		epoch(10, 5, 0) + ",10.20.1.6,API.OpenAI.com.,NOERROR\n" +
		epoch(10, 6, 0) + ",10.20.1.6,?,NOERROR\n" +
		epoch(10, 7, 0) + ",10.20.1.6,(none),NOERROR\n#close,2027-01-07-11-00-00\n"
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, first+second)}, opts(t, "zeek:hq"))
	if u := usageOf(imp, "addr:10.20.1.5", "anthropic-api", ViaDNS); u == nil || u.Events != 1 {
		t.Errorf("first block: %+v", u)
	}
	if u := usageOf(imp, "addr:10.20.1.6", "openai-api", ViaDNS); u == nil || u.Events != 1 {
		t.Errorf("second block with a changed separator and fields: %+v", u)
	}
	if imp.Files[0].Dropped[DropNoName] != 2 {
		t.Errorf("unset and empty markers are absent: %v", imp.Files[0].Dropped)
	}
	if imp.Partial {
		t.Errorf("both blocks are closed: %v", imp.PartialReasons)
	}
}

func TestZeekJSONFlatAndNested(t *testing.T) {
	flat := `{"ts":%s,"id.orig_h":"10.20.1.5","id.resp_h":"10.20.0.53","query":"api.anthropic.com","rcode_name":"NOERROR","answers":["160.79.104.10"],"TTLs":[60.0],"extra":{"a":[1,2]}}` + "\n"
	nested := `{"ts":%s,"id":{"orig_h":"10.20.1.5","orig_p":1,"resp_h":"10.20.0.53"},"query":"api.anthropic.com","rcode_name":"NOERROR"}` + "\n"
	ts := strings.TrimSuffix(epoch(10, 0, 0), "000")
	a, _ := mustRead(t, []File{textFile(ZeekDNS, fmt.Sprintf(flat, ts))}, opts(t, "zeek:hq"))
	b, _ := mustRead(t, []File{textFile(ZeekDNS, fmt.Sprintf(nested, ts))}, opts(t, "zeek:hq"))
	ua, ub := usageOf(a, "addr:10.20.1.5", "anthropic-api", ViaDNS), usageOf(b, "addr:10.20.1.5", "anthropic-api", ViaDNS)
	if ua == nil || ub == nil || *ua != *ub {
		t.Errorf("flat %+v and nested %+v differ", ua, ub)
	}
	if len(a.Files[0].UnreadFields) != 1 || a.Files[0].UnreadFields[0] != "extra" {
		t.Errorf("unread fields %v", a.Files[0].UnreadFields)
	}
	dup := `{"ts":` + ts + `,"id.orig_h":"10.20.1.5","query":"api.anthropic.com","query":"api.openai.com"}` + "\n"
	dupNested := `{"ts":` + ts + `,"id.orig_h":"10.20.1.5","id":{"orig_h":"10.20.1.9"},"query":"api.anthropic.com"}` + "\n"
	good := fmt.Sprintf(flat, ts)
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, good+good+good+dup+dupNested)}, opts(t, "zeek:hq"))
	if imp.Files[0].Dropped[DropBadJSON] != 2 {
		t.Errorf("a repeated member drops the line: %v", imp.Files[0].Dropped)
	}
	if u := usageOf(imp, "addr:10.20.1.9", "anthropic-api", ViaDNS); u != nil {
		t.Error("a dropped row made an event")
	}
}

func TestZeekTimeForms(t *testing.T) {
	want := time2027(10, 0, 0)
	row := func(ts string) string {
		return `{"ts":` + ts + `,"id.orig_h":"10.20.1.5","query":"api.anthropic.com"}` + "\n"
	}
	good := []string{fmt.Sprint(want.Unix()), fmt.Sprintf("%d.250000", want.Unix()), fmt.Sprint(want.UnixMilli()), `"` + iso(10, 0, 0) + `"`}
	for _, g := range good {
		imp, _ := mustRead(t, []File{textFile(ZeekDNS, row(g)+row(g))}, opts(t, "zeek:hq"))
		if imp.Window == nil || !imp.Window.Start.Equal(want) {
			t.Errorf("%s: window %+v", g, imp.Window)
		}
	}
	bad := []string{`"NaN"`, `-5`, `"-1.5"`, `1e30`, `"0x1p3"`, `"abc"`, `1400000000`, `null`, `""`}
	content := row(good[0])
	for _, b := range bad {
		content += row(b)
	}
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, content)}, opts(t, "zeek:hq"))
	if imp.Files[0].Dropped[DropBadTime] != len(bad) || imp.Counts.RowsRead != int64(len(bad))+1 {
		t.Errorf("dropped %v of %d bad times", imp.Files[0].Dropped, len(bad))
	}
}

func TestZeekUnterminatedIsPartial(t *testing.T) {
	open := strings.TrimSuffix(dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.anthropic.com", "NOERROR", "-", "-"}), "#close\t2027-01-07-11-00-00\n")
	o := opts(t, "zeek:hq")
	refusedWith(t, []File{textFile(ZeekDNS, open)}, o, CodePartial)
	o.Partial = true
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, open)}, o)
	if !imp.Partial || imp.PartialReasons[0] != PartialUnterminatedTSV || !imp.Files[0].Partial {
		t.Errorf("partial %v %v", imp.Partial, imp.PartialReasons)
	}
	var many [][6]string
	for i := range 400 {
		many = append(many, [6]string{epoch(10, i/60, i%60), fmt.Sprintf("10.20.1.%d", i%200+1), "api.anthropic.com", "NOERROR", "-", "-"})
	}
	full := dnsTSV(many...)
	cut := gz(t, []byte(full))
	cut = cut[:len(cut)-12] // the trailer and some data are gone
	o.Partial = false
	refusedWith(t, []File{memFile(ZeekDNS, "dns.log.gz", cut)}, o, CodePartial)
	o.Partial = true
	imp, _ = mustRead(t, []File{memFile(ZeekDNS, "dns.log.gz", cut)}, o)
	if !slicesContains(imp.PartialReasons, PartialTruncatedGzip) {
		t.Errorf("a truncated gzip: %v", imp.PartialReasons)
	}
}

func slicesContains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func time2027(h, m, s int) (t timeT) { return timeDate(2027, 1, 7, h, m, s) }

func TestZeekWrongPathRefused(t *testing.T) {
	conn := connTSV([5]string{epoch(10, 0, 0), "10.20.1.5", "160.79.104.10", "10", "20"})
	refusedWith(t, []File{textFile(ZeekDNS, conn)}, opts(t, "zeek:hq"), CodeWrongKind)
	dns := dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.anthropic.com", "NOERROR", "-", "-"})
	refusedWith(t, []File{textFile(ZeekDNS, dns), textFile(ZeekConn, dns)}, opts(t, "zeek:hq"), CodeWrongKind)
	json := `{"ts":1.7e9,"id.orig_h":"10.20.1.5","query":"api.anthropic.com"}` + "\n"
	refusedWith(t, []File{textFile(ZeekDNS, json), textFile(ZeekConn, json)}, opts(t, "zeek:hq"), CodeWrongKind)
	refusedWith(t, []File{textFile(ZeekDNS, "hello world\n")}, opts(t, "zeek:hq"), CodeWrongKind)
	refusedWith(t, []File{textFile(ZeekConn, conn)}, opts(t, "zeek:hq"), CodeUsage) // a conn log alone
}

func TestZeekConnJoinNeedsSameClientAndWindow(t *testing.T) {
	anth := "160.79.104.10"
	dns := dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.anthropic.com", "NOERROR", anth, "60.0"})
	cases := map[string]struct {
		conn [5]string
		want int64
	}{
		"same client, soon after":     {[5]string{epoch(10, 2, 0), "10.20.1.5", anth, "100", "200"}, 1},
		"another client's connection": {[5]string{epoch(10, 2, 0), "10.20.1.6", anth, "100", "200"}, 0},
		"another address":             {[5]string{epoch(10, 2, 0), "10.20.1.5", "203.0.113.9", "100", "200"}, 0},
		"before the lookup":           {[5]string{epoch(9, 59, 0), "10.20.1.5", anth, "100", "200"}, 0},
		"after the window (300 s)":    {[5]string{epoch(10, 6, 0), "10.20.1.5", anth, "100", "200"}, 0},
		"an hour later":               {[5]string{epoch(11, 30, 0), "10.20.1.5", anth, "100", "200"}, 0},
		"at the edge of the window":   {[5]string{epoch(10, 5, 0), "10.20.1.5", anth, "100", "200"}, 1},
	}
	for name, c := range cases {
		imp, _ := mustRead(t, []File{textFile(ZeekDNS, dns), textFile(ZeekConn, connTSV(c.conn))}, opts(t, "zeek:hq"))
		u := usageOf(imp, "addr:10.20.1.5", "anthropic-api", ViaConn)
		got := int64(0)
		if u != nil {
			got = u.Events
			if u.BytesOut != 100 || u.BytesIn != 200 {
				t.Errorf("%s: bytes %d %d", name, u.BytesOut, u.BytesIn)
			}
		}
		if got != c.want {
			t.Errorf("%s: %d connection events, want %d", name, got, c.want)
		}
	}
	// a long TTL widens the window, to at most an hour
	long := dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.anthropic.com", "NOERROR", anth, "86400.0"})
	for off, want := range map[int]int64{50: 1, 61: 0} {
		imp, _ := mustRead(t, []File{textFile(ZeekDNS, long), textFile(ZeekConn, connTSV([5]string{epoch(10, off, 0), "10.20.1.5", anth, "1", "1"}))}, opts(t, "zeek:hq"))
		u := usageOf(imp, "addr:10.20.1.5", "anthropic-api", ViaConn)
		if (u != nil) != (want == 1) {
			t.Errorf("+%d min with a long TTL: %+v", off, u)
		}
	}
}

func TestZeekConnSharedAddressUnattributed(t *testing.T) {
	shared := "104.18.1.1"
	dns := dnsTSV(
		[6]string{epoch(10, 0, 0), "10.20.1.5", "api.anthropic.com", "NOERROR", shared, "60.0"},
		[6]string{epoch(10, 0, 5), "10.20.1.5", "cdn.example.net", "NOERROR", shared, "60.0"},
	)
	conn := connTSV([5]string{epoch(10, 1, 0), "10.20.1.5", shared, "100", "200"})
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, dns), textFile(ZeekConn, conn)}, opts(t, "zeek:hq"))
	if usageOf(imp, "addr:10.20.1.5", "anthropic-api", ViaConn) != nil {
		t.Error("an address that also served a name not on the list was attributed")
	}
	if imp.Counts.BytesUnattributed != 300 {
		t.Errorf("bytes_unattributed %d", imp.Counts.BytesUnattributed)
	}
	// the other order of the same rows gives the same answer
	rev := dnsTSV(
		[6]string{epoch(10, 0, 5), "10.20.1.5", "cdn.example.net", "NOERROR", shared, "60.0"},
		[6]string{epoch(10, 0, 0), "10.20.1.5", "api.anthropic.com", "NOERROR", shared, "60.0"},
	)
	imp2, _ := mustRead(t, []File{textFile(ZeekDNS, rev), textFile(ZeekConn, conn)}, opts(t, "zeek:hq"))
	if imp2.Counts.BytesUnattributed != 300 {
		t.Error("row order changed the attribution")
	}
	// two AI services behind one address
	two := dnsTSV(
		[6]string{epoch(10, 0, 0), "10.20.1.5", "api.anthropic.com", "NOERROR", shared, "60.0"},
		[6]string{epoch(10, 0, 5), "10.20.1.5", "api.openai.com", "NOERROR", shared, "60.0"},
	)
	imp3, _ := mustRead(t, []File{textFile(ZeekDNS, two), textFile(ZeekConn, conn)}, opts(t, "zeek:hq"))
	if usageOf(imp3, "addr:10.20.1.5", "openai-api", ViaConn) != nil || imp3.Counts.BytesUnattributed != 300 {
		t.Error("an address shared by two services was attributed")
	}
}

func TestZeekNXDomainIsNotTraffic(t *testing.T) {
	dns := dnsTSV(
		[6]string{epoch(10, 0, 0), "10.20.1.5", "api.openai.com", "NXDOMAIN", "-", "-"},
		[6]string{epoch(10, 0, 1), "10.20.1.5", "api.openai.com", "NXDOMAIN", "-", "-"},
	)
	rejected := strings.Replace(dnsTSV([6]string{epoch(10, 0, 2), "10.20.1.5", "api.openai.com", "NOERROR", "-", "-"}), "\tF\n", "\tT\n", 1)
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, dns), textFile(ZeekDNS, rejected)}, opts(t, "zeek:hq"))
	u := usageOf(imp, "addr:10.20.1.5", "openai-api", ViaDNS)
	if u == nil || u.Events != 0 || u.NXDomain != 3 {
		t.Errorf("usage %+v", u)
	}
	// a lookup that got no answer is an event
	noans := dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.openai.com", "NOERROR", "-", "-"})
	imp, _ = mustRead(t, []File{textFile(ZeekDNS, noans)}, opts(t, "zeek:hq"))
	if u := usageOf(imp, "addr:10.20.1.5", "openai-api", ViaDNS); u == nil || u.Events != 1 {
		t.Errorf("a lookup with no answer: %+v", u)
	}
}

func TestZeekAnswersBounded(t *testing.T) {
	var ans, ttl []string
	for i := range 10000 {
		ans = append(ans, fmt.Sprintf("160.79.%d.%d", i/250, i%250+1))
		ttl = append(ttl, "60.0")
	}
	dns := dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.anthropic.com", "NOERROR", strings.Join(ans, ","), strings.Join(ttl, ",")})
	if len(dns) > MaxLine {
		dns = dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.anthropic.com", "NOERROR", strings.Join(ans[:3000], ","), "60.0"})
	}
	imp, _ := mustRead(t, []File{textFile(ZeekDNS, dns)}, opts(t, "zeek:hq"))
	_ = imp
	// answers beyond 64 are never read: a connection to the 65th does not join
	ans2 := strings.Join(ans[:70], ",")
	d := dnsTSV([6]string{epoch(10, 0, 0), "10.20.1.5", "api.anthropic.com", "NOERROR", ans2, "60.0"})
	conn := connTSV(
		[5]string{epoch(10, 1, 0), "10.20.1.5", ans[10], "1", "1"},
		[5]string{epoch(10, 1, 0), "10.20.1.5", ans[69], "1", "1"},
	)
	imp, _ = mustRead(t, []File{textFile(ZeekDNS, d), textFile(ZeekConn, conn)}, opts(t, "zeek:hq"))
	if u := usageOf(imp, "addr:10.20.1.5", "anthropic-api", ViaConn); u == nil || u.Events != 1 {
		t.Errorf("only the first 64 answers are read: %+v", u)
	}
	// a one-line JSON row with a huge list is bounded by the line limit
	big := `{"ts":` + strings.TrimSuffix(epoch(10, 0, 0), "000") + `,"id.orig_h":"10.20.1.5","query":"api.anthropic.com","answers":[` + strings.Repeat(`"160.79.1.1",`, 100000) + `"1.1.1.1"]}` + "\n"
	ok := `{"ts":` + strings.TrimSuffix(epoch(10, 0, 0), "000") + `,"id.orig_h":"10.20.1.5","query":"api.anthropic.com"}` + "\n"
	imp, _ = mustRead(t, []File{textFile(ZeekDNS, ok+ok+ok+big+big)}, opts(t, "zeek:hq"))
	if imp.Files[0].Dropped[DropLineTooLong] != 2 {
		t.Errorf("a line over the limit: %v", imp.Files[0].Dropped)
	}
}
