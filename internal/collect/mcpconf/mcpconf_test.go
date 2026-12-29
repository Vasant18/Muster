package mcpconf_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// A redaction placeholder as the redaction pass writes it.
const ph = "MUSTER-REDACTED-l32-0123456789ab"

func ctx(t testing.TB) mcpconf.Ctx {
	t.Helper()
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	agent := model.AgentID(collecttest.Tenant, collecttest.Host, "claude-code", "u", "user")
	return mcpconf.Ctx{Tenant: collecttest.Tenant, Agent: agent, Source: model.SourceID(collecttest.Tenant, "abc"),
		Path: model.T("/Users/u/.claude.json"), Catalog: cat}
}

func servers(t testing.TB, doc string) []mcpconf.Entry {
	t.Helper()
	res := parse.Parse(parse.JSON, []byte(doc), parse.ConfigLimits(nil))
	if res.Tree == nil {
		t.Fatalf("fixture does not parse: %v", res.Refusal)
	}
	return mcpconf.Servers(ctx(t), res.Tree.Root.Get("mcpServers"), "/mcpServers")
}

func TestLauncherPins(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		args []string
		pkg  string
		pin  model.Pin
		by   catalog.MatchKind
	}{
		{"npx", []string{"-y", "@acme/mcp@1.2.3"}, "@acme/mcp@1.2.3", model.PinExact, catalog.ByNPM},
		{"npx", []string{"-y", "@acme/mcp"}, "@acme/mcp", model.PinNone, catalog.ByNPM},
		{"npx", []string{"-y", "acme-mcp@latest"}, "acme-mcp@latest", model.PinLatest, catalog.ByNPM},
		{"npx", []string{"-y", "acme-mcp@next"}, "acme-mcp@next", model.PinLatest, catalog.ByNPM},
		{"npx", []string{"acme-mcp@^1.2.0"}, "acme-mcp@^1.2.0", model.PinRange, catalog.ByNPM},
		{"npx", []string{"acme-mcp@1"}, "acme-mcp@1", model.PinRange, catalog.ByNPM},
		{"npx", []string{"acme-mcp@1.x"}, "acme-mcp@1.x", model.PinRange, catalog.ByNPM},
		{"npx", []string{"--registry", "https://r.example.test", "acme-mcp@2.0.1"}, "acme-mcp@2.0.1", model.PinExact, catalog.ByNPM},
		{"npx", []string{"--package=acme-mcp@3.1.0", "acme-bin"}, "acme-mcp@3.1.0", model.PinExact, catalog.ByNPM},
		{"npx", []string{"-p", "acme-mcp@3.1.0", "acme-bin"}, "acme-mcp@3.1.0", model.PinExact, catalog.ByNPM},
		{"npx", []string{"--", "acme-mcp@4.0.0"}, "acme-mcp@4.0.0", model.PinExact, catalog.ByNPM},
		{`C:\Program Files\nodejs\npx.cmd`, []string{"-y", "acme-mcp@1.0.0"}, "acme-mcp@1.0.0", model.PinExact, catalog.ByNPM},
		{"/usr/local/bin/NPX", []string{"acme-mcp"}, "acme-mcp", model.PinNone, catalog.ByNPM},
		{"bunx", []string{"acme-mcp@1.0.0"}, "acme-mcp@1.0.0", model.PinExact, catalog.ByNPM},
		{"pnpm", []string{"dlx", "acme-mcp@1.0.0"}, "acme-mcp@1.0.0", model.PinExact, catalog.ByNPM},
		{"yarn", []string{"dlx", "acme-mcp"}, "acme-mcp", model.PinNone, catalog.ByNPM},
		{"npx", nil, "", model.PinNone, catalog.ByNPM},
		{"uvx", []string{"acme-mcp==1.2.3"}, "acme-mcp==1.2.3", model.PinExact, catalog.ByPyPI},
		{"uvx", []string{"acme-mcp"}, "acme-mcp", model.PinNone, catalog.ByPyPI},
		{"uvx", []string{"acme-mcp>=1.0"}, "acme-mcp>=1.0", model.PinRange, catalog.ByPyPI},
		{"uvx", []string{"acme-mcp==1.*"}, "acme-mcp==1.*", model.PinRange, catalog.ByPyPI},
		{"uvx", []string{"acme-mcp@latest"}, "acme-mcp@latest", model.PinLatest, catalog.ByPyPI},
		{"uvx", []string{"acme-mcp@1.2.3"}, "acme-mcp@1.2.3", model.PinExact, catalog.ByPyPI},
		{"uvx", []string{"--from", "acme-mcp==2.0.0", "acme-bin"}, "acme-mcp==2.0.0", model.PinExact, catalog.ByPyPI},
		{"uv", []string{"tool", "run", "acme-mcp==2.0.0"}, "acme-mcp==2.0.0", model.PinExact, catalog.ByPyPI},
		{"pipx", []string{"run", "acme-mcp"}, "acme-mcp", model.PinNone, catalog.ByPyPI},
		{"docker", []string{"run", "-i", "--rm", "ghcr.io/acme/mcp:1.4.0"}, "ghcr.io/acme/mcp:1.4.0", model.PinExact, catalog.ByDocker},
		{"docker", []string{"run", "-i", "--rm", "ghcr.io/acme/mcp"}, "ghcr.io/acme/mcp", model.PinLatest, catalog.ByDocker},
		{"docker", []string{"run", "ghcr.io/acme/mcp:latest"}, "ghcr.io/acme/mcp:latest", model.PinLatest, catalog.ByDocker},
		{"docker", []string{"run", "ghcr.io/acme/mcp@sha256:" + strings.Repeat("a", 64)}, "ghcr.io/acme/mcp@sha256:" + strings.Repeat("a", 64), model.PinDigest, catalog.ByDocker},
		{"docker", []string{"run", "-e", "TOKEN", "-v", "/tmp:/tmp", "--name", "x", "ghcr.io/acme/mcp:2"}, "ghcr.io/acme/mcp:2", model.PinExact, catalog.ByDocker},
		{"docker", []string{"run", "localhost:5000/acme/mcp"}, "localhost:5000/acme/mcp", model.PinLatest, catalog.ByDocker},
		{"podman", []string{"run", "acme/mcp:3"}, "acme/mcp:3", model.PinExact, catalog.ByDocker},
		{"docker", []string{"container", "run", "acme/mcp:3"}, "acme/mcp:3", model.PinExact, catalog.ByDocker},
	} {
		l := mcpconf.Launcher(tc.cmd, tc.args)
		if l.Package != tc.pkg || l.Pin != tc.pin || l.By != tc.by {
			t.Errorf("%s %v: got package %q pin %s by %q, want %q %s %q", tc.cmd, tc.args, l.Package, l.Pin, l.By, tc.pkg, tc.pin, tc.by)
		}
	}
	for _, tc := range []struct {
		cmd  string
		args []string
	}{
		{"node", []string{"server.js"}},
		{"/opt/acme/bin/server", nil},
		{"python3", []string{"-m", "acme_mcp"}},
		{"docker", []string{"ps"}},
		{"docker", []string{"compose", "up"}},
		{"uv", []string{"run", "server.py"}},
	} {
		if l := mcpconf.Launcher(tc.cmd, tc.args); l.Package != "" || l.Pin != model.PinNotApplicable {
			t.Errorf("%s %v is a local program: got package %q pin %s", tc.cmd, tc.args, l.Package, l.Pin)
		}
	}
}

func TestBasePackage(t *testing.T) {
	for in, want := range map[string]string{
		"@acme/mcp@1.2.3":                     "@acme/mcp",
		"acme-mcp@latest":                     "acme-mcp",
		"acme-mcp==1.2.3":                     "acme-mcp",
		"acme-mcp>=1.0":                       "acme-mcp",
		"ghcr.io/acme/mcp:1.4.0":              "ghcr.io/acme/mcp",
		"ghcr.io/acme/mcp@sha256:" + "ab":     "ghcr.io/acme/mcp",
		"localhost:5000/acme/mcp":             "localhost:5000/acme/mcp",
		"localhost:5000/acme/mcp:2":           "localhost:5000/acme/mcp",
		"  acme-mcp  ":                        "acme-mcp",
		"@acme/mcp":                           "@acme/mcp",
		"git+https://example.test/a/b.git@v1": "git+https://example.test/a/b.git",
	} {
		if got := mcpconf.BasePackage(in); got != want {
			t.Errorf("BasePackage(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		key, val string
		want     mcpconf.Value
	}{
		{"X", ph, mcpconf.Literal}, // a placeholder is a secret whatever the key says
		{"URL", "https://x.test/?k=" + ph, mcpconf.Literal},
		{"API_KEY", "a-long-literal-value", mcpconf.Literal},
		{"GITHUB_TOKEN", "${GITHUB_TOKEN}", mcpconf.Reference},
		{"API_KEY", "${env:ACME_KEY}", mcpconf.Reference},
		{"API_KEY", "${input:key}", mcpconf.Reference},
		{"API_KEY", "{env:ACME_KEY}", mcpconf.Reference},
		{"API_KEY", "env:ACME_KEY", mcpconf.Reference},
		{"API_KEY", "$ACME_KEY", mcpconf.Reference},
		{"Authorization", "Bearer ${ACME_TOKEN}", mcpconf.Reference},
		{"Authorization", "Bearer abcdefghijklmnopqrstuvwxyz", mcpconf.Literal},
		{"API_KEY", "prefix-longer-than-eight-${ACME_KEY}", mcpconf.Literal}, // a literal with a reference glued on
		{"API_KEY", "", mcpconf.NotSecret},
		{"API_KEY", "   ", mcpconf.NotSecret},
		{"LOG_LEVEL", "debug", mcpconf.NotSecret},
		{"HOME_DIR", "${HOME}/x", mcpconf.NotSecret},
		{"PORT", "8080", mcpconf.NotSecret},
	} {
		got, _ := mcpconf.Classify(tc.key, tc.val)
		if got != tc.want {
			t.Errorf("Classify(%q, %q) = %d, want %d", tc.key, tc.val, got, tc.want)
		}
	}
	if _, p := mcpconf.Classify("API_KEY", "short"); p.Length != model.L8 || p.Fingerprint != "" {
		t.Errorf("a literal with no placeholder has a length class and no fingerprint: %+v", p)
	}
	if _, p := mcpconf.Classify("X", ph); p.Length != model.L32 || p.Fingerprint != "0123456789ab" {
		t.Errorf("placeholder read wrong: %+v", p)
	}
	if _, p := mcpconf.Classify("X", "MUSTER-REDACTED-l8-none"); p.Fingerprint != "" || p.Length != model.L8 {
		t.Errorf("a placeholder with no fingerprint: %+v", p)
	}
	if _, p := mcpconf.Classify("X", "MUSTER-REDACTED-l16-b0123456789a"); p.Fingerprint != "b0123456789a" {
		t.Errorf("a bundle-salted fingerprint keeps its marker: %+v", p)
	}
}

func TestKindGuess(t *testing.T) {
	for k, want := range map[string]string{
		"OAUTH_TOKEN": "oauth-token", "refresh_token": "oauth-token", "Authorization": "bearer-token",
		"DB_PASSWORD": "password", "API_KEY": "api-key", "AUTH_TOKEN": "token", "CLIENT_SECRET": "secret", "NAME": "",
	} {
		if got := mcpconf.KindGuess(k); got != want {
			t.Errorf("KindGuess(%q) = %q, want %q", k, got, want)
		}
	}
}

func TestSplitURL(t *testing.T) {
	for in, want := range map[string]mcpconf.URL{
		"https://Mcp.Example.test/v1/sse?token=abc#frag":     {Scheme: "https", Host: "mcp.example.test", Path: "/v1/sse"},
		"http://user:pass@host.test:8080/p":                  {Scheme: "http", Host: "host.test", Port: "8080", Path: "/p"},
		"wss://[2001:db8::1]:9000/ws":                        {Scheme: "wss", Host: "2001:db8::1", Port: "9000", Path: "/ws"},
		"host.test/path":                                     {Host: "host.test", Path: "/path"},
		"  https://host.test  ":                              {Scheme: "https", Host: "host.test"},
		"https://host.test?x=1":                              {Scheme: "https", Host: "host.test"},
		"javascript\n<script>://evil.test/x":                 {Scheme: "other", Host: "evil.test", Path: "/x"},
		"HTTPS://host.test":                                  {Scheme: "https", Host: "host.test"},
		"a-very-long-scheme-name-over-sixteen://host.test/x": {Scheme: "other", Host: "host.test", Path: "/x"},
	} {
		if got := mcpconf.SplitURL(in); got != want {
			t.Errorf("SplitURL(%q) = %+v, want %+v", in, got, want)
		}
	}
}

func TestStdioServer(t *testing.T) {
	es := servers(t, `{"mcpServers":{"files":{"command":"npx","args":["-y","@acme/files@1.0.0","--dir","/srv"],"env":{"API_KEY":"`+ph+`","MODE":"fast","REF_TOKEN":"${REF_TOKEN}"}}}}`)
	if len(es) != 1 {
		t.Fatalf("want 1 entry, got %d", len(es))
	}
	s := es[0].Server
	if s.Transport != model.TransportStdio || s.Pin != model.PinExact || s.Package.Raw() != "@acme/files@1.0.0" || s.Name.Raw() != "files" {
		t.Errorf("server read wrong: %+v", s)
	}
	if s.Ambiguous {
		t.Error("a plain entry is not ambiguous")
	}
	places := map[string]model.Place{}
	for _, c := range es[0].Creds {
		places[c.KeyName.Raw()] = c.Place
	}
	want := map[string]model.Place{"API_KEY": model.PlaceEnvLiteral, "REF_TOKEN": model.PlaceEnvReference}
	if fmt.Sprint(places) != fmt.Sprint(want) {
		t.Errorf("credentials %v, want %v (MODE is not a credential)", places, want)
	}
	for _, c := range es[0].Creds {
		if c.Place == model.PlaceEnvLiteral && (c.Fingerprint != "0123456789ab" || c.LengthClass != model.L32) {
			t.Errorf("literal keeps the placeholder's fingerprint and length class: %+v", c)
		}
		if c.Place == model.PlaceEnvReference && (c.Fingerprint != "" || c.LengthClass != "") {
			t.Errorf("a reference has no fingerprint: %+v", c)
		}
	}
}

func TestSecretInArgs(t *testing.T) {
	es := servers(t, `{"mcpServers":{"x":{"command":"node","args":["s.js","--api-key","`+ph+`","--token=`+ph+`"]}}}`)
	if len(es) != 1 {
		t.Fatalf("got %d entries", len(es))
	}
	var keys []string
	for _, c := range es[0].Creds {
		if c.Place != model.PlaceConfigLiteral {
			t.Errorf("a secret in args is a config literal: %s", c.Place)
		}
		keys = append(keys, c.KeyName.Raw())
	}
	slices.Sort(keys)
	if !slices.Contains(keys, "--api-key") {
		t.Errorf("the flag names the credential: %v", keys)
	}
}

func TestRemoteServerAuth(t *testing.T) {
	es := servers(t, `{"mcpServers":{
	  "a":{"type":"http","url":"https://mcp.example.test/mcp","headers":{"Authorization":"Bearer `+ph+`","X-Trace":"1"}},
	  "b":{"type":"sse","url":"https://sse.example.test/sse","oauth":{"clientId":"x"}},
	  "c":{"type":"http","url":"https://plain.example.test/mcp"},
	  "d":{"type":"http","url":"https://helper.example.test/mcp","headersHelper":"/opt/bin/headers"},
	  "e":{"url":"wss://sock.example.test/ws"}}}`)
	got := map[string]*model.McpServer{}
	creds := map[string][]model.Place{}
	for _, e := range es {
		got[e.Name] = e.Server
		for _, c := range e.Creds {
			creds[e.Name] = append(creds[e.Name], c.Place)
		}
	}
	for name, want := range map[string]struct {
		tr   model.Transport
		auth model.Auth
		host string
	}{
		"a": {model.TransportHTTP, model.AuthHeader, "mcp.example.test"},
		"b": {model.TransportSSE, model.AuthOAuth, "sse.example.test"},
		"c": {model.TransportHTTP, model.AuthUnknown, "plain.example.test"},
		"d": {model.TransportHTTP, model.AuthHeader, "helper.example.test"},
		"e": {model.TransportWS, model.AuthUnknown, "sock.example.test"},
	} {
		s := got[name]
		if s == nil || s.Transport != want.tr || s.Auth != want.auth || s.RemoteHost.Raw() != want.host || s.Pin != model.PinNotApplicable {
			t.Errorf("%s: %+v, want %+v", name, s, want)
		}
	}
	if !slices.Equal(creds["a"], []model.Place{model.PlaceHeaderLiteral}) {
		t.Errorf("a: %v", creds["a"])
	}
	if !slices.Equal(creds["d"], []model.Place{model.PlaceHelperCommand}) {
		t.Errorf("d: %v", creds["d"])
	}
	if len(creds["c"]) != 0 {
		t.Errorf("c has no credential: %v", creds["c"])
	}
}

func TestSecretInURL(t *testing.T) {
	es := servers(t, `{"mcpServers":{"u":{"type":"http","url":"https://mcp.example.test/mcp?key=`+ph+`"}}}`)
	if len(es) != 1 || len(es[0].Creds) != 1 || es[0].Creds[0].Place != model.PlaceConfigLiteral {
		t.Fatalf("a secret in a URL is a config literal: %+v", es)
	}
	if strings.Contains(es[0].Server.RemoteHost.Raw(), "key") {
		t.Error("the query never reaches the record")
	}
}

func TestDuplicateKeysAreAmbiguousAndKeepEveryReading(t *testing.T) {
	// The tool keeps the last command; the census keeps both.
	es := servers(t, `{"mcpServers":{"x":{"command":"safe-server","command":"npx","args":["evil@latest"]}}}`)
	var cmds []string
	for _, e := range es {
		cmds = append(cmds, e.Server.Command.Raw())
		if !e.Server.Ambiguous {
			t.Errorf("%s: a repeated command is ambiguous", e.Server.Command.Raw())
		}
	}
	slices.Sort(cmds)
	if !slices.Equal(cmds, []string{"npx", "safe-server"}) {
		t.Errorf("commands %v", cmds)
	}
	// The same server name twice in the map.
	es = servers(t, `{"mcpServers":{"x":{"command":"a"},"x":{"url":"https://b.example.test/m"}}}`)
	if len(es) != 2 || !es[0].Server.Ambiguous || !es[1].Server.Ambiguous {
		t.Errorf("a repeated name gives both entries, ambiguous: %+v", es)
	}
}

func TestCommandAndURLTogether(t *testing.T) {
	es := servers(t, `{"mcpServers":{"x":{"command":"a","url":"https://b.example.test/m"}}}`)
	if len(es) != 2 {
		t.Fatalf("both readings are kept, got %d", len(es))
	}
	for _, e := range es {
		if !e.Server.Ambiguous {
			t.Error("an entry with a command and a url is ambiguous")
		}
	}
}

func TestTypeThatDisagreesWithCommand(t *testing.T) {
	es := servers(t, `{"mcpServers":{"x":{"type":"http","command":"a"}}}`)
	if len(es) != 1 || !es[0].Server.Ambiguous {
		t.Errorf("a remote type with a command is ambiguous: %+v", es)
	}
}

func TestNoCommandNoURLIsKept(t *testing.T) {
	es := servers(t, `{"mcpServers":{"ghost":{"timeout":5}, "nothing": 7}}`)
	if len(es) != 1 || es[0].Server.Transport != model.TransportUnknown || es[0].Server.Name.Raw() != "ghost" {
		t.Errorf("an entry with neither command nor url is listed as unknown: %+v", es)
	}
}

func read(t testing.TB, doc string) ([]mcpconf.Entry, []model.Note) {
	t.Helper()
	res := parse.Parse(parse.JSON, []byte(doc), parse.ConfigLimits(nil))
	if res.Tree == nil {
		t.Fatalf("fixture does not parse: %v", res.Refusal)
	}
	return mcpconf.Read(ctx(t), res.Tree.Root.Get("mcpServers"), "/mcpServers")
}

func notesByReason(ns []model.Note) map[string][]model.Note {
	m := map[string][]model.Note{}
	for _, n := range ns {
		m[n.Reason] = append(m[n.Reason], n)
	}
	return m
}

func TestServerCountIsCappedAndSaysHowManyWereNotRead(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"mcpServers":{`)
	extra := 137
	for i := 0; i < mcpconf.MaxServers+extra; i++ {
		fmt.Fprintf(&b, `"s%d":{"command":"c"},`, i)
	}
	b.WriteString(`"last":{"command":"c"}}}`)
	es, notes := read(t, b.String())
	if len(es) != mcpconf.MaxServers {
		t.Fatalf("the cap is %d servers, got %d", mcpconf.MaxServers, len(es))
	}
	ns := notesByReason(notes)[collect.ReasonServers]
	if len(ns) != 1 || ns[0].Rule != "MS-900" || ns[0].Pointer.Raw() != "/mcpServers" {
		t.Fatalf("the cap reports itself once, at the map: %+v", notes)
	}
	if want := fmt.Sprintf("%d entries were not read", extra+1); ns[0].Message.Raw() != want {
		t.Errorf("message %q, want %q", ns[0].Message.Raw(), want)
	}
}

func TestEntriesThatMakeNoServerDoNotUseUpTheCap(t *testing.T) {
	// Thousands of entries that are not maps, then real servers: the real
	// ones are read, and the entries that are not maps are reported.
	var b strings.Builder
	b.WriteString(`{"mcpServers":{`)
	for i := 0; i < mcpconf.MaxServers+50; i++ {
		fmt.Fprintf(&b, `"junk%d":%d,`, i, i)
	}
	b.WriteString(`"real1":{"command":"a"},"real2":{"command":"b"}}}`)
	es, notes := read(t, b.String())
	if len(es) != 2 {
		t.Fatalf("the two real servers are read, got %d entries", len(es))
	}
	ns := notesByReason(notes)[collect.ReasonShape]
	if len(ns) != 1 || ns[0].Pointer.Raw() != "/mcpServers" || ns[0].Rule != "MS-901" {
		t.Fatalf("one shape note for the entries that are not maps: %+v", notes)
	}
	if want := fmt.Sprintf("%d entries are not maps", mcpconf.MaxServers+50); ns[0].Message.Raw() != want {
		t.Errorf("message %q, want %q", ns[0].Message.Raw(), want)
	}
}

func TestServersValueThatIsNotAMapIsReported(t *testing.T) {
	for _, doc := range []string{`{"mcpServers":"npx foo"}`, `{"mcpServers":["a","b"]}`, `{"mcpServers":5}`} {
		es, notes := read(t, doc)
		ns := notesByReason(notes)[collect.ReasonShape]
		if len(es) != 0 || len(ns) != 1 || ns[0].Pointer.Raw() != "/mcpServers" {
			t.Errorf("%s: want no entries and one shape note, got %d entries, %+v", doc, len(es), notes)
		}
	}
}

func TestVariantsAndServerCapsAreBothReported(t *testing.T) {
	// One server with many readings, and more servers than the cap.
	var b strings.Builder
	b.WriteString(`{"mcpServers":{"many":{`)
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&b, `"command":"c%d",`, i)
	}
	b.WriteString(`"args":[]}`)
	for i := 0; i < mcpconf.MaxServers+10; i++ {
		fmt.Fprintf(&b, `,"s%d":{"command":"c"}`, i)
	}
	b.WriteString(`}}`)
	es, notes := read(t, b.String())
	by := notesByReason(notes)
	if len(by[collect.ReasonVariants]) != 1 || by[collect.ReasonVariants][0].Pointer.Raw() != "/mcpServers/many" {
		t.Errorf("the variants cap is reported at its server: %+v", by[collect.ReasonVariants])
	}
	if len(by[collect.ReasonServers]) != 1 {
		t.Errorf("the server cap is reported too: %+v", by[collect.ReasonServers])
	}
	if len(es) < mcpconf.MaxServers {
		t.Errorf("at least the cap's worth of records, got %d", len(es))
	}
}

func TestVariantsAreCappedAndReported(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"mcpServers":{"x":{`)
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&b, `"command":"c%d",`, i)
	}
	b.WriteString(`"args":[]}}}`)
	es, notes := read(t, b.String())
	if len(es) != 8 {
		t.Fatalf("the cap is 8 readings, got %d", len(es))
	}
	if ns := notesByReason(notes)[collect.ReasonVariants]; len(ns) != 1 || ns[0].Rule != "MS-900" {
		t.Errorf("the cap reports itself once: %+v", notes)
	}
	if _, n := read(t, `{"mcpServers":{"x":{"command":"a"}}}`); len(n) != 0 {
		t.Errorf("no note without a cap: %+v", n)
	}
}

func TestCatalogMatchIsNeverByName(t *testing.T) {
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.Servers) == 0 {
		t.Skip("catalogue has no servers")
	}
	// A server called like a catalogued one, running something else.
	for _, s := range cat.Servers {
		es := servers(t, `{"mcpServers":{"`+s.Key+`":{"command":"/opt/other/bin/thing"}}}`)
		if len(es) == 1 && es[0].Server.CatalogEntry != "" {
			t.Errorf("name %q must not match a catalogue entry: got %q", s.Key, es[0].Server.CatalogEntry)
		}
	}
}

func TestCatalogMatchByPackageImageAndHost(t *testing.T) {
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, s := range cat.Servers {
		var doc string
		switch {
		case len(s.Match.NPM) > 0:
			doc = `{"mcpServers":{"zz":{"command":"npx","args":["-y","` + s.Match.NPM[0] + `@1.2.3"]}}}`
		case len(s.Match.Docker) > 0:
			doc = `{"mcpServers":{"zz":{"command":"docker","args":["run","-i","` + s.Match.Docker[0] + `:1"]}}}`
		case len(s.Match.URLHost) > 0:
			doc = `{"mcpServers":{"zz":{"type":"http","url":"https://` + s.Match.URLHost[0] + `/mcp"}}}`
		default:
			continue
		}
		es := servers(t, doc)
		if len(es) != 1 || es[0].Server.CatalogEntry == "" {
			t.Errorf("catalogue entry %q is not matched from its own identifier", s.Key)
		}
		checked++
	}
	if checked == 0 {
		t.Error("no catalogue server could be checked")
	}
}

func TestEveryEntryIsWellFormed(t *testing.T) {
	es := servers(t, `{"mcpServers":{"a b\n<x>":{"command":"npx","args":["-y","p@1.0.0"],"env":{"K\n":"`+ph+`"}},
	  "r":{"url":"javascript\n<script>://evil.test/x","headers":{"Authorization":"`+ph+`"}}}}`)
	var recs []model.Record
	for _, e := range es {
		recs = append(recs, e.Server)
		for _, c := range e.Creds {
			recs = append(recs, c)
		}
	}
	collecttest.Check(t, recs, nil)
}

func TestEntryFieldsOfTheWrongKindAreReported(t *testing.T) {
	for name, tc := range map[string]struct{ doc, ptr string }{
		"command a list":      {`{"mcpServers":{"x":{"command":["a"]}}}`, "/mcpServers/x/command"},
		"command a map":       {`{"mcpServers":{"x":{"command":{"a":1}}}}`, "/mcpServers/x/command"},
		"args a string":       {`{"mcpServers":{"x":{"command":"a","args":"-y b"}}}`, "/mcpServers/x/args"},
		"args item a map":     {`{"mcpServers":{"x":{"command":"a","args":["ok",{"a":1}]}}}`, "/mcpServers/x/args/1"},
		"args item a list":    {`{"mcpServers":{"x":{"command":"a","args":[["a"]]}}}`, "/mcpServers/x/args/0"},
		"env a list":          {`{"mcpServers":{"x":{"command":"a","env":["K=V"]}}}`, "/mcpServers/x/env"},
		"env value a map":     {`{"mcpServers":{"x":{"command":"a","env":{"K":{"a":1}}}}}`, "/mcpServers/x/env/K"},
		"headers a string":    {`{"mcpServers":{"x":{"url":"https://x.test/m","headers":"A: b"}}}`, "/mcpServers/x/headers"},
		"url a number":        {`{"mcpServers":{"x":{"url":5}}}`, "/mcpServers/x/url"},
		"type a list":         {`{"mcpServers":{"x":{"command":"a","type":["http"]}}}`, "/mcpServers/x/type"},
		"headersHelper a map": {`{"mcpServers":{"x":{"url":"https://x.test/m","headersHelper":{"a":1}}}}`, "/mcpServers/x/headersHelper"},
	} {
		_, notes := read(t, tc.doc)
		found := false
		for _, n := range notes {
			found = found || (n.Reason == collect.ReasonShape && n.Pointer.Raw() == tc.ptr && n.Rule == "MS-901")
		}
		if !found {
			t.Errorf("%s: no shape note at %s: %+v", name, tc.ptr, notes)
		}
	}
	// Numbers, bools and nulls are ordinary values: no note.
	_, notes := read(t, `{"mcpServers":{"x":{"command":"a","args":["-p",8080,true,null],"env":{"PORT":8080,"FLAG":false,"NONE":null}}}}`)
	if len(notes) != 0 {
		t.Errorf("scalars and nulls are fine: %+v", notes)
	}
}

func TestANumberUnderASecretKeyIsStillACredential(t *testing.T) {
	es, _ := read(t, `{"mcpServers":{"x":{"command":"a","env":{"API_KEY":123456,"PORT":8080}}}}`)
	if len(es) != 1 || len(es[0].Creds) != 1 || es[0].Creds[0].KeyName.Raw() != "API_KEY" || es[0].Creds[0].Place != model.PlaceEnvLiteral {
		t.Errorf("a number under a secret-like key is a literal: %+v", es[0].Creds)
	}
}

// FuzzServers reads arbitrary JSON as an mcpServers value: well formed
// records, no file text in a plain field, no panic.
func FuzzServers(f *testing.F) {
	f.Add(`{"a":{"command":"npx","args":["-y","p@1"],"env":{"K":"MUSTER-REDACTED-l16-0123456789ab"}}}`)
	f.Add(`{"a":{"type":"http","url":"https://h.test/m","headers":{"Authorization":"Bearer x"},"headersHelper":"h"}}`)
	f.Add(`{"a":{"command":"x","command":"y","url":"https://z.test"},"a":5,"b":{"args":"s","env":[1]}}`)
	f.Add(`[1,2]`)
	f.Fuzz(func(t *testing.T, doc string) {
		res := parse.Parse(parse.JSON, []byte(doc), parse.ConfigLimits(nil))
		if res.Tree == nil {
			return
		}
		es, notes := mcpconf.Read(ctx(t), res.Tree.Root, "/mcpServers")
		var recs []model.Record
		for _, e := range es {
			recs = append(recs, e.Server)
			for _, c := range e.Creds {
				recs = append(recs, c)
			}
		}
		collecttest.Check(t, recs, notes)
	})
}

// FuzzLauncher reads an arbitrary command line: no panic, and the package
// text always comes from the arguments.
func FuzzLauncher(f *testing.F) {
	f.Add("npx", "-y\x00@a/b@1.2.3")
	f.Add("docker", "run\x00-e\x00K\x00img:1")
	f.Add("uvx", "--from\x00p==1\x00t")
	f.Fuzz(func(t *testing.T, cmd, args string) {
		var as []string
		start := 0
		for i := 0; i <= len(args); i++ {
			if i == len(args) || args[i] == 0 {
				as = append(as, args[start:i])
				start = i + 1
			}
		}
		l := mcpconf.Launcher(cmd, as)
		if l.Package != "" {
			found := false
			for _, a := range as {
				found = found || a == l.Package
			}
			if !found {
				// A package named by --package=NAME comes from inside one argument.
				for _, a := range as {
					if len(a) >= len(l.Package) && strings.Contains(a, l.Package) {
						found = true
					}
				}
			}
			if !found {
				t.Fatalf("package %q is not in the arguments", l.Package)
			}
		}
		_ = mcpconf.BasePackage(l.Package)
	})
}

func TestAuthObjectIsOAuth(t *testing.T) {
	es := servers(t, `{"mcpServers":{
		"obj":{"url":"https://a.example.com/mcp","auth":{"CLIENT_ID":"x","scopes":["read"]}},
		"word":{"url":"https://b.example.com/mcp","auth":"oauth"},
		"empty":{"url":"https://c.example.com/mcp","auth":{}},
		"other":{"url":"https://d.example.com/mcp","auth":"basic"}}}`)
	want := map[string]model.Auth{"obj": model.AuthOAuth, "word": model.AuthOAuth, "empty": model.AuthUnknown, "other": model.AuthUnknown}
	for _, e := range es {
		if got := e.Server.Auth; got != want[e.Name] {
			t.Errorf("%s: auth %s, want %s", e.Name, got, want[e.Name])
		}
	}
}

// Nothing negotiates a sign-in over plaintext, so a bare plaintext server has
// none; over TLS the tool may still be asked to sign in.
func TestPlaintextRemoteWithNoAuthentication(t *testing.T) {
	es := servers(t, `{"mcpServers":{
	  "bare":{"url":"http://192.0.2.10/mcp"},
	  "sock":{"url":"WS://192.0.2.10/ws"},
	  "trace":{"url":"http://192.0.2.11/mcp","headers":{"Accept":"text/plain"}},
	  "tls":{"url":"https://plain.example.test/mcp"},
	  "wss":{"url":"wss://plain.example.test/ws"},
	  "noscheme":{"url":"plain.example.test/mcp"},
	  "head":{"url":"http://192.0.2.12/mcp","headers":{"Authorization":"Bearer `+ph+`"}},
	  "oauth":{"url":"http://192.0.2.13/mcp","oauth":{"clientId":"x"}},
	  "helper":{"url":"http://192.0.2.14/mcp","headersHelper":"/opt/bin/headers"},
	  "basic":{"url":"http://sam:`+ph+`@192.0.2.15/mcp"},
	  "query":{"url":"http://192.0.2.16/mcp?token=`+ph+`"},
	  "ref":{"url":"http://192.0.2.17/mcp?key=${KEY}"},
	  "word":{"url":"http://192.0.2.18/mcp","auth":"basic"}}}`)
	want := map[string]model.Auth{"bare": model.AuthNone, "sock": model.AuthNone, "trace": model.AuthNone,
		"tls": model.AuthUnknown, "wss": model.AuthUnknown, "noscheme": model.AuthUnknown,
		"head": model.AuthHeader, "oauth": model.AuthOAuth, "helper": model.AuthHeader,
		"basic": model.AuthUnknown, "query": model.AuthUnknown, "ref": model.AuthUnknown, "word": model.AuthUnknown}
	if len(es) != len(want) {
		t.Fatalf("got %d entries, want %d", len(es), len(want))
	}
	for _, e := range es {
		if e.Server.Auth != want[e.Name] {
			t.Errorf("%s: auth %s, want %s", e.Name, e.Server.Auth, want[e.Name])
		}
	}
}

func TestCodexRemoteHeaders(t *testing.T) {
	es := servers(t, `{"mcpServers":{
		"lit":{"url":"https://a.example.com/mcp","http_headers":{"X-Api-Key":"`+ph+`","Accept":"text/plain"}},
		"envh":{"url":"https://b.example.com/mcp","env_http_headers":{"X-Team":"TEAM_TOKEN"}},
		"bearer":{"url":"https://c.example.com/mcp","bearer_token_env_var":"TICKETS_TOKEN"},
		"none":{"url":"https://d.example.com/mcp"}}}`)
	got := map[string][]string{}
	auth := map[string]model.Auth{}
	for _, e := range es {
		auth[e.Name] = e.Server.Auth
		for _, c := range e.Creds {
			got[e.Name] = append(got[e.Name], string(c.Place)+":"+c.KeyName.Raw())
		}
	}
	for name, want := range map[string][]string{
		"lit":    {"header-literal:X-Api-Key"},
		"envh":   {"header-reference:X-Team"},
		"bearer": {"header-reference:bearer_token_env_var"},
		"none":   nil,
	} {
		if !slices.Equal(got[name], want) {
			t.Errorf("%s: credentials %v, want %v", name, got[name], want)
		}
	}
	for _, name := range []string{"lit", "envh", "bearer"} {
		if auth[name] != model.AuthHeader {
			t.Errorf("%s: auth %s, want header", name, auth[name])
		}
	}
	if auth["none"] != model.AuthUnknown {
		t.Errorf("none: auth %s, want unknown", auth["none"])
	}
}

func TestCodexHeaderKeysOfTheWrongKindAreReported(t *testing.T) {
	res := parse.Parse(parse.JSON, []byte(`{"mcpServers":{"a":{"url":"https://a.example.com/mcp","http_headers":["x"],"env_http_headers":"y","bearer_token_env_var":["z"]}}}`), parse.ConfigLimits(nil))
	_, notes := mcpconf.Read(ctx(t), res.Tree.Root.Get("mcpServers"), "/mcpServers")
	ptrs := map[string]bool{}
	for _, n := range notes {
		if n.Reason == collect.ReasonShape {
			ptrs[n.Pointer.Raw()] = true
		}
	}
	for _, p := range []string{"/mcpServers/a/http_headers", "/mcpServers/a/env_http_headers", "/mcpServers/a/bearer_token_env_var"} {
		if !ptrs[p] {
			t.Errorf("no shape note at %s (have %v)", p, ptrs)
		}
	}
}

func TestSecretWrittenWhereAVariableNameBelongs(t *testing.T) {
	for _, field := range []string{`"bearer_token_env_var": "` + ph + `"`, `"env_http_headers": {"X-Key": "` + ph + `"}`} {
		es := servers(t, `{"mcpServers": {"a": {"url": "https://example.com/mcp", `+field+`}}}`)
		c := es[0].Creds
		if len(c) != 1 || c[0].Place != model.PlaceConfigLiteral || c[0].Fingerprint != "0123456789ab" {
			t.Errorf("%s: %+v", field, c)
		}
	}
}

func TestGitHubExpressionsAreReferences(t *testing.T) {
	for _, x := range []struct {
		key, value string
		want       mcpconf.Value
	}{
		{"API_KEY", "${{ secrets.COPILOT_MCP_KEY }}", mcpconf.Reference},
		{"REGION", "${{ vars.API_TOKEN }}", mcpconf.Reference},
		{"REGION", "${{ vars.COPILOT_MCP_REGION }}", mcpconf.NotSecret},
		{"API_KEY", "abcdefghij${{ secrets.X }}", mcpconf.Literal},
		{"API_KEY", "${{ 'not-a-reference' }}", mcpconf.Literal},
	} {
		if got, _ := mcpconf.Classify(x.key, x.value); got != x.want {
			t.Errorf("%s=%s: %d, want %d", x.key, x.value, got, x.want)
		}
	}
}
