package network

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func zscaler(rows ...string) string {
	return "time,cip,devicehostname,host,url,reqsize,respsize,login,ua,action\n" + strings.Join(rows, "\n") + "\n"
}

func TestProxyAliasesPerProduct(t *testing.T) {
	zs := zscaler(`Fri Jan  7 10:00:00 2027,10.20.1.5,alice-mbp.corp.acme.example,api.anthropic.com,api.anthropic.com/v1/messages,100,200,alice@corp.acme.example,claude-cli/1.0 (x),Allowed`)
	pan := "ReceiveTime,SourceAddress,URL/Filename,BytesSent,BytesReceived,SourceUser,Action\n" +
		"2027/01/07 10:00:00,10.20.1.5,api.anthropic.com/v1/messages,100,200,alice@corp.acme.example,allow\n"
	cf := "Datetime,SrcIP,QueryName,DeviceName,Email,Action\n" +
		iso(10, 0, 0) + ",10.20.1.5,api.anthropic.com,alice-mbp.corp.acme.example,alice@corp.acme.example,allow\n"
	for name, c := range map[string]struct{ csv, client string }{
		"zscaler":    {zs, "name:alice-mbp.corp.acme.example"},
		"palo alto":  {pan, "addr:10.20.1.5"},
		"cloudflare": {cf, "name:alice-mbp.corp.acme.example"},
	} {
		o := opts(t, "proxy:p")
		o.TZ = time.UTC
		imp, _ := mustRead(t, []File{textFile(ProxyCSV, c.csv)}, o)
		u := usageOf(imp, c.client, "anthropic-api", ViaProxy)
		if u == nil || u.Events != 1 || !u.FirstSeen.Equal(time2027(10, 0, 0)) {
			t.Errorf("%s: %+v (clients %+v)", name, u, imp.Clients)
			continue
		}
		_, cl := clientByKey(imp, c.client)
		if cl.Users.State != "one" || cl.Users.User != "alice@corp.acme.example" {
			t.Errorf("%s: users %+v", name, cl.Users)
		}
	}
	// the Zscaler row carries bytes and a user agent product
	o := opts(t, "proxy:p")
	o.TZ = time.UTC
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, zs)}, o)
	u := usageOf(imp, "name:alice-mbp.corp.acme.example", "anthropic-api", ViaProxy)
	_, cl := clientByKey(imp, "name:alice-mbp.corp.acme.example")
	if u.BytesOut != 100 || u.BytesIn != 200 || len(cl.UAProducts) != 1 || cl.UAProducts[0].Product != "claude-cli/1.0" {
		t.Errorf("bytes %d/%d, ua %+v", u.BytesOut, u.BytesIn, cl.UAProducts)
	}
}

func TestProxyAmbiguousHeaderRefused(t *testing.T) {
	csv := "time,cip,srcip,host,action\n" + iso(10, 0, 0) + ",10.20.1.5,10.20.1.6,api.openai.com,allow\n"
	o := opts(t, "proxy:p")
	refusedWith(t, []File{textFile(ProxyCSV, csv)}, o, CodeAmbiguousHeader)
	o.Columns = map[string]string{fClientIP: "srcip"}
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, csv)}, o)
	if usageOf(imp, "addr:10.20.1.6", "openai-api", ViaProxy) == nil {
		t.Error("--column did not pick the column")
	}
	repeat := "time,cip,host,host\n" + iso(10, 0, 0) + ",10.20.1.5,api.openai.com,api.mistral.ai\n"
	refusedWith(t, []File{textFile(ProxyCSV, repeat)}, opts(t, "proxy:p"), CodeAmbiguousHeader)
	o.Columns = map[string]string{fClientIP: "nothere"}
	refusedWith(t, []File{textFile(ProxyCSV, csv)}, o, CodeUsage)
	o.Columns = map[string]string{fClientIP: "srcip", fUser: "nothere"}
	refusedWith(t, []File{textFile(ProxyCSV, csv)}, o, CodeUsage)
}

func TestProxyUndecidedHeadersNotAliases(t *testing.T) {
	csv := "time,hostname,identity,url\n" + iso(10, 0, 0) + ",alice-mbp.corp.acme.example,alice,https://api.openai.com/v1\n"
	o := opts(t, "proxy:p")
	refusedWith(t, []File{textFile(ProxyCSV, csv)}, o, CodeMissingField)
	o.Columns = map[string]string{fClient: "hostname", fUser: "identity"}
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, csv)}, o)
	if usageOf(imp, "name:alice-mbp.corp.acme.example", "openai-api", ViaProxy) == nil {
		t.Errorf("hostname with --column: %+v", imp.Clients)
	}
	if len(imp.Files[0].ColumnsUsed) != 4 {
		t.Errorf("the output names the headers used: %v", imp.Files[0].ColumnsUsed)
	}
}

func TestProxyURLReducedToHost(t *testing.T) {
	cases := map[string]string{
		"https://api.openai.com/v1/chat?key=SECRET":  "api.openai.com",
		"api.openai.com:443/v1":                      "api.openai.com",
		"https://user:pw@api.openai.com:8443/x#frag": "api.openai.com",
		"HTTPS://API.OpenAI.com./x":                  "api.openai.com",
		"//api.openai.com/x":                         "api.openai.com",
		"https://api.openai.com\\@evil.example/x":    "api.openai.com",
		"https://[2001:db8::1]:443/x":                "",
		"https://160.79.104.10/api.openai.com":       "",
		"https://api.openai.com.evil.example/":       "api.openai.com.evil.example",
	}
	var rows []string
	for u := range cases {
		rows = append(rows, fmt.Sprintf(`%s,10.20.1.5,%q`, iso(10, 0, 0), u))
	}
	csv := "time,cip,url\n" + strings.Join(rows, "\n") + "\n"
	o := opts(t, "proxy:p")
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, csv)}, o)
	u := usageOf(imp, "addr:10.20.1.5", "openai-api", ViaProxy)
	if u == nil || u.Events != 6 {
		t.Errorf("six of the URLs name api.openai.com: %+v", u)
	}
	if imp.Counts.NamesNotInList != 3 {
		t.Errorf("names not in the list %d", imp.Counts.NamesNotInList)
	}
	for _, canary := range []string{"SECRET", "frag", "pw", "8443", "v1"} {
		if b, _ := marshal(imp); strings.Contains(string(b), canary) {
			t.Errorf("%q is in the import", canary)
		}
	}
	// a destination name and a URL that differ both count
	both := "time,cip,host,url\n" + iso(10, 0, 0) + ",10.20.1.5,api.openai.com,https://api.mistral.ai/x\n"
	imp, _ = mustRead(t, []File{textFile(ProxyCSV, both)}, o)
	if usageOf(imp, "addr:10.20.1.5", "openai-api", ViaProxy) == nil || usageOf(imp, "addr:10.20.1.5", "mistral-api", ViaProxy) == nil || imp.Counts.RowsAI != 1 {
		t.Errorf("both names count: %+v", imp.Usage)
	}
}

func TestProxyTimeZoneRequired(t *testing.T) {
	csv := zscaler(`Fri Jan  7 10:00:00 2027,10.20.1.5,,api.openai.com,,1,2,,,Allowed`)
	o := opts(t, "proxy:p")
	refusedWith(t, []File{textFile(ProxyCSV, csv)}, o, CodeTimeZoneUnknown)
	ist, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skip("no tz database")
	}
	o.TZ = ist
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, csv)}, o)
	if !imp.Window.Start.Equal(time.Date(2027, 1, 7, 4, 30, 0, 0, time.UTC)) {
		t.Errorf("read in Asia/Kolkata: %v", imp.Window.Start)
	}
	// a time with a zone, or an epoch, needs none
	abs := "time,cip,host\n" + iso(10, 0, 0) + ",10.20.1.5,api.openai.com\n" + fmt.Sprint(time2027(10, 0, 5).Unix()) + ",10.20.1.5,api.openai.com\n"
	if _, err := tryRead(abs, opts(t, "proxy:p")); err != nil {
		t.Errorf("absolute times: %v", err)
	}
}

func tryRead(csv string, o Options) (*Import, error) {
	imp, _, err := Read([]File{textFile(ProxyCSV, csv)}, o)
	return imp, err
}

func TestProxyLocalTimeAtClockChange(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip("no tz database")
	}
	o := opts(t, "proxy:p")
	o.TZ = ny
	// 2027-03-14 02:30 does not exist; 2027-11-07 01:30 occurs twice
	csv := "time,cip,host\n2027-03-14 02:30:00,10.20.1.5,api.openai.com\n"
	o.Now = time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, csv)}, o)
	if imp.Counts.AmbiguousLocalTime != 1 {
		t.Errorf("a time that does not exist: %d", imp.Counts.AmbiguousLocalTime)
	}
	csv = "time,cip,host\n2027-11-07 01:30:00,10.20.1.5,api.openai.com\n"
	imp, _ = mustRead(t, []File{textFile(ProxyCSV, csv)}, o)
	if imp.Counts.AmbiguousLocalTime != 1 || !imp.Window.Start.Equal(time.Date(2027, 11, 7, 5, 30, 0, 0, time.UTC)) {
		t.Errorf("a time that occurs twice is read as its first instant: %d %v", imp.Counts.AmbiguousLocalTime, imp.Window.Start)
	}
}

func TestProxyBlockedIsStillAnEvent(t *testing.T) {
	csv := zscaler(
		`Fri Jan  7 10:00:00 2027,10.20.1.5,,api.openai.com,,1,2,,,Blocked`,
		`Fri Jan  7 10:00:01 2027,10.20.1.5,,api.openai.com,,1,2,,,Allowed`,
		`Fri Jan  7 10:00:02 2027,10.20.1.5,,api.openai.com,,1,2,,,Denied by policy`,
		`Fri Jan  7 10:00:03 2027,10.20.1.5,,api.openai.com,,1,2,,,`,
	)
	o := opts(t, "proxy:p")
	o.TZ = time.UTC
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, csv)}, o)
	u := usageOf(imp, "addr:10.20.1.5", "openai-api", ViaProxy)
	if u.Events != 4 || u.Blocked != 2 {
		t.Errorf("events %d blocked %d", u.Events, u.Blocked)
	}
}

func TestProxyFormulaHeaderNeverAlias(t *testing.T) {
	csv := "time,cip,host,=cmd|' /C calc'!A0,\x1b[31mred,\u202ebidi\n" + iso(10, 0, 0) + ",10.20.1.5,api.openai.com,1,2,3\n"
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, csv)}, opts(t, "proxy:p"))
	un := imp.Files[0].UnreadFields
	if len(un) != 3 {
		t.Fatalf("unread %q", un)
	}
	for _, h := range un {
		if strings.ContainsAny(h, "=\x1b'|") || strings.Contains(h, "\u202e") || strings.Contains(h, "calc'") {
			t.Errorf("an unread header is listed raw: %q", h)
		}
	}
	// a formula header that cleans to an alias is still not one
	alias := "time,cip,host,=user\n" + iso(10, 0, 0) + ",10.20.1.5,api.openai.com,mallory\n"
	imp, _ = mustRead(t, []File{textFile(ProxyCSV, alias)}, opts(t, "proxy:p"))
	if _, cl := clientByKey(imp, "addr:10.20.1.5"); cl.Users.State != "none" {
		t.Errorf("=user was read as the user column: %+v", cl.Users)
	}
	long := "time,cip,host," + strings.Repeat("h", 500) + "\n" + iso(10, 0, 0) + ",10.20.1.5,api.openai.com,1\n"
	imp, _ = mustRead(t, []File{textFile(ProxyCSV, long)}, opts(t, "proxy:p"))
	if len(imp.Files[0].UnreadFields[0]) != MaxUnreadLen {
		t.Errorf("a long header is cut: %d", len(imp.Files[0].UnreadFields[0]))
	}
}

func TestProxyNotCSVRefused(t *testing.T) {
	for name, content := range map[string]string{
		"squid":  "1483864800.123    230 10.20.1.5 TCP_TUNNEL/200 5120 CONNECT api.openai.com:443 - HIER_DIRECT/160.79.104.10 -\n",
		"w3c":    "#Software: Microsoft\n#Fields: date time c-ip cs-uri-stem\n2027-01-07 10:00:00 10.20.1.5 /x\n",
		"html":   "<html><body>Access denied</body></html>",
		"tar":    strings.Repeat("a", 257) + "ustar" + strings.Repeat("\x00", 300),
		"zip":    "PK\x03\x04" + strings.Repeat("x", 50),
		"utf16":  "\xff\xfet\x00i\x00m\x00e\x00",
		"nul":    "time,cip,host\n" + "a\x00b,c,d\n",
		"empty":  "",
		"header": "time,cip\n",
		"json":   `{"error":"unauthorized","message":"token expired"}`,
	} {
		_, _, err := Read([]File{textFile(ProxyCSV, content)}, opts(t, "proxy:p"))
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a CSV with no row after the header is an empty import
	imp, _ := mustRead(t, []File{textFile(ProxyCSV, "time,cip,host\n")}, opts(t, "proxy:p"))
	if imp.Counts.RowsRead != 0 || imp.Window != nil || len(imp.Usage) != 0 {
		t.Errorf("empty import: %+v", imp.Counts)
	}
}
