package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/network"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

const netSettings = "network_sources = [\"proxy:zscaler\", \"zeek:edge\", \"veil:ci\"]\n" +
	"network_scope = [\"10.20.0.0/16\", \".corp.acme.example\"]\n" +
	"network_shared = [\"10.20.0.53\"]\n"

func networkTenant(t *testing.T, settings string) *testApp {
	t.Helper()
	ta := newTestApp(t)
	ta.initAcme(t)
	p := ta.tenantPath("tenant.toml")
	write(t, p, settings+string(read(t, p)))
	return ta
}

// netTime is a CSV time inside the test clock's last day.
func netTime(h, m int) string {
	return time.Date(2027, 1, 7, h, m, 0, 0, time.UTC).Format(time.RFC3339)
}

func (ta *testApp) importProxy(t *testing.T, name, body string, extra ...string) int {
	t.Helper()
	p := ta.export(t, name, body)
	return ta.do(append([]string{"import-network", "--source", "proxy:zscaler", "--tz", "UTC"}, append(extra, "proxy-csv="+p)...)...)
}

func (ta *testApp) storedNetworkFiles(t *testing.T) []string {
	t.Helper()
	m, _ := filepath.Glob(ta.tenantPath("network/*"))
	return m
}

const proxyHead = "time,cip,devicehostname,host,url,login,ua,action\n"

func TestNetworkImportGoesIntoTheCensus(t *testing.T) {
	ta := networkTenant(t, netSettings)
	if c := ta.do("import", laptopBundle(t, ta, t0, bypass)); c != exitOK {
		t.Fatalf("import: %d: %s", c, ta.err.String())
	}
	var pl planted
	canary := pl.add(tokens.Shapes["github-classic"].Good(11))
	pathCanary := "pathcanary" + tokens.Fill(12, tokens.Alpha, 13)
	rows := proxyHead +
		netTime(10, 0) + ",10.20.1.5,bob-laptop,api.deepseek.com,https://api.deepseek.com/v1/" + pathCanary + "?k=" + canary + ",bob@corp.acme.example,curl/8.4 " + canary + ",allowed\n" +
		netTime(10, 1) + ",10.20.1.5,bob-laptop,api.anthropic.com,api.anthropic.com/v1/messages,bob@corp.acme.example,claude-cli/1.0,allowed\n" +
		netTime(10, 2) + ",10.20.7.7,-,api.openai.com,api.openai.com/v1/chat,-,-,allowed\n" +
		netTime(10, 3) + ",10.20.0.53,-,api.openai.com,api.openai.com/v1/chat,-,-,allowed\n"
	if c := ta.importProxy(t, "proxy.csv", rows); c != exitOK {
		t.Fatalf("import-network: exit %d: %s", c, ta.err.String())
	}
	stored := ta.storedNetworkFiles(t)
	if len(stored) != 1 {
		t.Fatalf("stored files: %v", stored)
	}
	if fi, _ := os.Stat(stored[0]); fi.Mode().Perm() != 0o400 {
		t.Errorf("stored import mode %v", fi.Mode().Perm())
	}
	body := gunzipFile(t, stored[0])
	for _, probe := range append(pl.probes(), pathCanary, "/v1/messages", "v1/chat") {
		if strings.Contains(body, probe) || strings.Contains(ta.out.String()+ta.err.String(), probe) {
			t.Errorf("the import holds or prints %q", probe)
		}
	}
	ta.out.Reset()
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
	if !strings.Contains(ta.out.String(), "1 host(s), 1 network source(s)") {
		t.Errorf("census: %s", ta.out.String())
	}
	snap, _ := latestSnapshot(t, ta)
	var host, loose int
	for _, f := range snap.Findings {
		if f.Rule != "MS-040" {
			continue
		}
		if f.Severity.Name() == "medium" {
			host++
		} else {
			loose++
		}
	}
	// deepseek from the collected host is unexplained; anthropic is explained by Claude Code; the resolver is shared
	if host != 1 || loose != 1 {
		t.Errorf("MS-040: %d on the host, %d unattributed", host, loose)
	}
	files := reportFiles(t, ta)
	for name, b := range files {
		for _, probe := range append(pl.probes(), pathCanary) {
			if strings.Contains(b, probe) {
				t.Errorf("%s holds %q", name, probe)
			}
		}
	}
	for _, want := range []string{"Network evidence", "1 network source read", "10.20.7.7", "not matched to a collected host", "not seen"} {
		if !strings.Contains(files["report.md"], want) {
			t.Errorf("report.md lacks %q", want)
		}
	}
	for _, want := range []string{`"network"`, `"MS-040"`, `"observed-client"`} {
		if !strings.Contains(files["census.json"], want) {
			t.Errorf("census.json lacks %s", want)
		}
	}
}

func TestNetworkUnlistedSourceRefused(t *testing.T) {
	ta := networkTenant(t, netSettings)
	p := ta.export(t, "p.csv", proxyHead)
	c := ta.do("import-network", "--source", "proxy:other", "--tz", "UTC", "proxy-csv="+p)
	if c != exitRefused || !strings.Contains(ta.err.String(), "network_sources") || len(ta.storedNetworkFiles(t)) != 0 {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
}

func TestNetworkNoScopeRefused(t *testing.T) {
	ta := networkTenant(t, "network_sources = [\"proxy:zscaler\"]\n")
	if c := ta.importProxy(t, "p.csv", proxyHead+netTime(10, 0)+",10.20.1.5,-,api.openai.com,-,-,-,allowed\n"); c != exitRefused ||
		!strings.Contains(ta.err.String(), "network_scope") || len(ta.storedNetworkFiles(t)) != 0 {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
}

func TestNetworkSourceNeedsTheKindsPrefix(t *testing.T) {
	ta := networkTenant(t, netSettings)
	p := ta.export(t, "p.csv", proxyHead)
	if c := ta.do("import-network", "--source", "zeek:edge", "proxy-csv="+p); c != exitUsage {
		t.Fatalf("exit %d", c)
	}
}

func TestNetworkForeignLogRefused(t *testing.T) {
	ta := networkTenant(t, netSettings)
	var b strings.Builder
	b.WriteString(proxyHead)
	for i := 0; i < 8; i++ {
		fmt.Fprintf(&b, "%s,192.168.%d.5,-,api.openai.com,-,-,-,allowed\n", netTime(10, i), i)
	}
	b.WriteString(netTime(11, 0) + ",10.20.1.5,-,api.openai.com,-,-,-,allowed\n")
	if c := ta.importProxy(t, "p.csv", b.String()); c != exitRefused || !strings.Contains(ta.err.String(), "wrong-tenant") || len(ta.storedNetworkFiles(t)) != 0 {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	ta.err.Reset()
	if c := ta.importProxy(t, "p2.csv", b.String(), "--filter-scope"); c != exitOK {
		t.Fatalf("--filter-scope: exit %d: %s", c, ta.err.String())
	}
	if len(ta.storedNetworkFiles(t)) != 1 || strings.Contains(gunzipFile(t, ta.storedNetworkFiles(t)[0]), "192.168.") {
		t.Fatal("an address outside the scope was stored")
	}
}

func TestNetworkPartialAndOverlap(t *testing.T) {
	ta := networkTenant(t, netSettings)
	body := proxyHead + netTime(10, 0) + ",10.20.1.5,-,api.openai.com,-,-,-,allowed\n"
	covers := "--covers=" + netTime(0, 0) + ".." + netTime(23, 0)
	if c := ta.importProxy(t, "a.csv", body, covers); c != exitRefused || !strings.Contains(ta.err.String(), "partial") {
		t.Fatalf("a set that ends well before its stated window: exit %d: %s", c, ta.err.String())
	}
	if c := ta.importProxy(t, "a.csv", body, covers, "--partial"); c != exitOK {
		t.Fatalf("--partial: exit %d: %s", c, ta.err.String())
	}
	ta.out.Reset()
	if c := ta.importProxy(t, "a.csv", body, covers, "--partial"); c != exitOK || !strings.Contains(ta.out.String(), "already imported") || len(ta.storedNetworkFiles(t)) != 1 {
		t.Fatalf("the same files again: exit %d: %s %v", c, ta.out.String(), ta.storedNetworkFiles(t))
	}
	other := proxyHead + netTime(11, 0) + ",10.20.1.6,-,api.openai.com,-,-,-,allowed\n"
	covers2 := "--covers=" + netTime(11, 0) + ".." + netTime(11, 5)
	if c := ta.importProxy(t, "b.csv", other, covers2); c != exitRefused || !strings.Contains(ta.err.String(), "overlap") {
		t.Fatalf("an overlapping window: exit %d: %s", c, ta.err.String())
	}
	if len(ta.storedNetworkFiles(t)) != 1 {
		t.Fatal("a refused import was stored")
	}
}

func TestNetworkMalformedAndBombRefused(t *testing.T) {
	ta := networkTenant(t, netSettings)
	for name, body := range map[string]string{
		"html":    "<!DOCTYPE html><html><body>error</body></html>\n",
		"archive": "PK\x03\x04" + strings.Repeat("x", 100),
		"utf16":   "\xff\xfet\x00i\x00m\x00e\x00",
		"nocols":  "a,b\n1,2\n",
	} {
		ta.err.Reset()
		if c := ta.importProxy(t, name+".csv", body); c != exitRefused {
			t.Errorf("%s: exit %d: %s", name, c, ta.err.String())
		}
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte(proxyHead))
	zero := make([]byte, 1<<20)
	for i := 0; i < 40; i++ {
		zw.Write(zero)
	}
	zw.Close()
	p := ta.export(t, "bomb.csv.gz", buf.String())
	if c := ta.do("import-network", "--source", "proxy:zscaler", "--tz", "UTC", "proxy-csv="+p); c != exitRefused || len(ta.storedNetworkFiles(t)) != 0 {
		t.Errorf("a gzip bomb: exit %d: %s", c, ta.err.String())
	}
}

func TestNetworkTenantIsolation(t *testing.T) {
	ta := networkTenant(t, netSettings)
	body := proxyHead + netTime(10, 0) + ",10.20.1.5,-,api.deepseek.com,-,-,-,allowed\n"
	if c := ta.importProxy(t, "p.csv", body); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("tenant", "init", "other", "--name", "Other"); c != exitOK {
		t.Fatalf("init other: %d %s", c, ta.err.String())
	}
	src := ta.storedNetworkFiles(t)[0]
	dst := filepath.Join(ta.env["MUSTER_HOME"], "tenants", "other", "network")
	os.MkdirAll(dst, 0o700)
	if err := os.WriteFile(filepath.Join(dst, filepath.Base(src)), read(t, src), 0o400); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(ta.env["MUSTER_HOME"], "tenants", "other", "tenant.toml")
	write(t, p, netSettings+string(read(t, p)))
	ta.err.Reset()
	if c := ta.do("census", "--tenant", "other"); c == exitOK && strings.Contains(ta.out.String(), "network source") {
		t.Fatalf("another tenant's import was read: %s", ta.out.String())
	}
	if !strings.Contains(ta.err.String(), "another tenant") {
		t.Errorf("no word about the foreign file: %s", ta.err.String())
	}
}

func TestNetworkMapRowMatchesAHost(t *testing.T) {
	ta := networkTenant(t, netSettings)
	if c := ta.do("import", laptopBundle(t, ta, t0, bypass)); c != exitOK {
		t.Fatalf("import: %d: %s", c, ta.err.String())
	}
	body := proxyHead + netTime(10, 0) + ",10.20.1.5,-,api.deepseek.com,-,-,-,allowed\n"
	if c := ta.importProxy(t, "p.csv", body); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	count := func() (medium, low int) {
		if c := ta.do("census"); c != exitOK {
			t.Fatalf("census: %d %s", c, ta.err.String())
		}
		ta.later(time.Hour)
		snap, _ := latestSnapshot(t, ta)
		for _, f := range snap.Findings {
			if f.Rule == "MS-040" && f.Severity.Name() == "medium" {
				medium++
			} else if f.Rule == "MS-040" {
				low++
			}
		}
		return
	}
	if m, l := count(); m != 0 || l != 1 {
		t.Fatalf("without evidence: %d medium, %d low", m, l)
	}
	snap, _ := latestSnapshot(t, ta)
	var hostID string
	for _, in := range snap.Inputs {
		if in.Network == "" {
			hostID = string(in.Host)
		}
	}
	write(t, ta.tenantPath("network-clients.csv"), "client,host\naddr:10.20.1.5,"+hostID+"\naddr:10.20.0.53,"+hostID+"\n")
	if m, l := count(); m != 1 || l != 0 {
		t.Fatalf("with a map row: %d medium, %d low", m, l)
	}
}

func TestNetworkStoredNameMustMatchItsContent(t *testing.T) {
	ta := networkTenant(t, netSettings)
	if c := ta.importProxy(t, "p.csv", proxyHead+netTime(10, 0)+",10.20.1.5,-,api.deepseek.com,-,-,-,allowed\n"); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	src := ta.storedNetworkFiles(t)[0]
	renamed := filepath.Join(filepath.Dir(src), "20270101T000000Z-"+strings.Repeat("a", 12)+".json.gz")
	if err := os.Rename(src, renamed); err != nil {
		t.Fatal(err)
	}
	ta.err.Reset()
	ta.do("census")
	if !strings.Contains(ta.err.String(), "does not match") {
		t.Errorf("a renamed import was read: %s", ta.err.String())
	}
}

func TestNetworkSourceRemovedFromTenantIsLeftOut(t *testing.T) {
	ta := networkTenant(t, netSettings)
	if c := ta.importProxy(t, "p.csv", proxyHead+netTime(10, 0)+",10.20.1.5,-,api.deepseek.com,-,-,-,allowed\n"); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("import", laptopBundle(t, ta, t0, bypass)); c != exitOK {
		t.Fatalf("import: %d: %s", c, ta.err.String())
	}
	p := ta.tenantPath("tenant.toml")
	write(t, p, strings.Replace(string(read(t, p)), `"proxy:zscaler", `, "", 1))
	ta.err.Reset()
	ta.do("census")
	if !strings.Contains(ta.err.String(), "no longer in network_sources") {
		t.Errorf("a source the tenant no longer lists was read: %s", ta.err.String())
	}
	snap, _ := latestSnapshot(t, ta)
	for _, f := range snap.Findings {
		if f.Rule == "MS-040" {
			t.Error("a source the tenant no longer lists raised MS-040")
		}
	}
}

func TestNetworkTokenShapedNamesAreNotStored(t *testing.T) {
	ta := networkTenant(t, netSettings)
	var pl planted
	tok := pl.add(tokens.Shapes["github-classic"].Good(21))
	rows := proxyHead + netTime(10, 0) + ",10.20.1.5," + tok + ",api.deepseek.com,-," + tok + "," + tok + "/1.0,allowed\n"
	if c := ta.importProxy(t, "p.csv", rows); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	body := gunzipFile(t, ta.storedNetworkFiles(t)[0])
	for _, probe := range pl.probes() {
		if strings.Contains(body, probe) || strings.Contains(ta.out.String()+ta.err.String(), probe) {
			t.Errorf("a token-shaped name was kept or printed: %q", probe)
		}
	}
}

func TestNetworkTooManyFilesRefused(t *testing.T) {
	ta := networkTenant(t, netSettings)
	p := ta.export(t, "d.log", "x")
	args := []string{"import-network", "--source", "zeek:edge"}
	for i := 0; i < 33; i++ {
		args = append(args, "zeek-dns="+p)
	}
	if c := ta.do(args...); c != exitRefused || !strings.Contains(ta.err.String(), "the limit is") || len(ta.storedNetworkFiles(t)) != 0 {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
}

func TestNetworkOnlyNamedImportsAreReadFromTheFolder(t *testing.T) {
	ta := networkTenant(t, netSettings)
	if c := ta.importProxy(t, "p.csv", proxyHead+netTime(10, 0)+",10.20.1.5,-,api.deepseek.com,-,-,-,allowed\n"); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	dir := filepath.Dir(ta.storedNetworkFiles(t)[0])
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not an import"), 0o600); err != nil {
		t.Fatal(err)
	}
	ta.err.Reset()
	if c := ta.do("census"); c != exitOK || strings.Contains(ta.err.String(), "notes.txt") {
		t.Fatalf("a stray file in the folder: exit %d: %s", c, ta.err.String())
	}
}

func TestNetworkImportOfAnotherTenantInTheFolderIsRefused(t *testing.T) {
	ta := networkTenant(t, netSettings)
	body := proxyHead + netTime(10, 0) + ",10.20.1.5,-,api.deepseek.com,-,-,-,allowed\n"
	if c := ta.importProxy(t, "p.csv", body); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	dir := filepath.Dir(ta.storedNetworkFiles(t)[0])
	scope, err := network.NewScope([]string{"10.20.0.0/16"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	f := network.File{Name: "p.csv", Kind: network.ProxyCSV, Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body + "\n")), nil }}
	imp, _, err := network.Read([]network.File{f}, network.Options{Tenant: "other", Source: "proxy:zscaler", Now: t0, TZ: time.UTC, Scope: scope, List: cat.AIList})
	if err != nil {
		t.Fatal(err)
	}
	enc, err := network.Encode(imp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, imp.FileName()), enc, 0o600); err != nil {
		t.Fatal(err)
	}
	ta.err.Reset()
	ta.do("census")
	if !strings.Contains(ta.err.String(), imp.FileName()+": refused: imported for another tenant") {
		t.Errorf("another tenant's import was not refused where it was read: %s", ta.err.String())
	}
}

func TestNetworkSecretLikeCoversEveryShape(t *testing.T) {
	eng, err := redact.Default()
	if err != nil {
		t.Fatal(err)
	}
	like := secretLike(eng)
	for name, r := range tokens.Shapes {
		if !like(r.Good(21)) {
			t.Errorf("%s: a token of this shape is not secret-like", name)
		}
	}
	if like("alice-mbp") || like("api.deepseek.com") {
		t.Error("a plain name is secret-like")
	}
}

func TestNetworkCapitalsInATokenDoNotHideIt(t *testing.T) {
	ta := networkTenant(t, netSettings)
	key := tokens.Shapes["aws-key-id"].Good(5)
	rows := proxyHead + netTime(10, 0) + ",10.20.1.5," + key + ",api.deepseek.com,-," + key + ",-,allowed\n"
	if c := ta.importProxy(t, "p.csv", rows); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	body := strings.ToLower(gunzipFile(t, ta.storedNetworkFiles(t)[0]))
	if strings.Contains(body, strings.ToLower(key)) {
		t.Error("a key with capitals was stored in lower case")
	}
}

func TestNetworkSymlinkedExportRefused(t *testing.T) {
	ta := networkTenant(t, netSettings)
	real := ta.export(t, "p.csv", proxyHead+netTime(10, 0)+",10.20.1.5,-,api.deepseek.com,-,-,-,allowed\n")
	link := filepath.Join(filepath.Dir(real), "link.csv")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("no symlinks here")
	}
	c := ta.do("import-network", "--source", "proxy:zscaler", "--tz", "UTC", "proxy-csv="+link)
	if c == exitOK || len(ta.storedNetworkFiles(t)) != 0 {
		t.Fatalf("a symlink was read: exit %d: %s", c, ta.err.String())
	}
}
