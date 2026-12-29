package catalog

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

func aiList(t *testing.T) *AIList {
	t.Helper()
	return mustBuiltin(t).AIList
}

func TestAIDomainsSchema(t *testing.T) {
	sb, err := os.ReadFile("../../docs/architecture/formats/ai-domains.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(sb)
	if err != nil {
		t.Fatal(err)
	}
	b, err := data.ReadFile("data/ai-domains.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(b); err != nil {
		t.Fatal(err)
	}
	if n := len(aiList(t).Entries); n < 20 {
		t.Errorf("%d entries", n)
	}
}

func TestNetworkDomainMatchIsLabelBounded(t *testing.T) {
	l := aiList(t)
	cases := map[string]string{
		"api.anthropic.com":                            "anthropic-api",
		"API.Anthropic.COM.":                           "anthropic-api",
		"x.api.anthropic.com":                          "",
		"api.openai.com.evil.example":                  "",
		"api.0penai.com":                               "",
		"res1.openai.azure.com":                        "azure-openai",
		"openai.azure.com":                             "azure-openai",
		"openai.azure.com.evil.example":                "",
		"notopenai.azure.com":                          "",
		"us-central1-aiplatform.googleapis.com":        "vertex-ai-regional",
		"-aiplatform.googleapis.com":                   "",
		"a.b-aiplatform.googleapis.com":                "",
		"bedrock-runtime.us-east-1.amazonaws.com":      "bedrock-runtime",
		"bedrock-runtime.a.b.amazonaws.com":            "",
		"bedrock-runtime..amazonaws.com":               "",
		"bedrock-runtime-fips.us-east-1.amazonaws.com": "bedrock-runtime-fips",
		"foo.githubcopilot.com":                        "github-copilot",
		"githubcopilot.com.evil.example":               "",
		"github.com":                                   "",
		"api.openai.com\x00":                           "",
		"api.openai.com ":                              "",
		"api.%6fpenai.com":                             "",
		"*.openai.com":                                 "",
		"":                                             "",
		strings.Repeat("a.", 130) + "com":              "",
	}
	for name, want := range cases {
		e, ok := l.Match(name)
		if ok != (want != "") || e.Key != want {
			t.Errorf("Match(%q) = %q, %v; want %q", name, e.Key, ok, want)
		}
	}
	if _, ok := mustBuiltin(t).AIDomain("x.openai.azure.com"); !ok {
		t.Error("Catalog.AIDomain does not read the list")
	}
}

func TestAIDomainsRefuseBroadEntries(t *testing.T) {
	entry := func(key, match, domain string) string {
		return `{"key":"` + key + `","match":"` + match + `","domain":"` + domain +
			`","provider":"acme","category":"model-api","shared":false,"source":"https://example.com/x","confirmed":false}`
	}
	doc := func(entries ...string) []byte {
		return []byte(`{"schema":"muster.ai-domains/1.0","version":"2027.01.1","entries":[` + strings.Join(entries, ",") + `]}`)
	}
	good := entry("a-one", "suffix", "acme-ai.example.com")
	if _, err := ParseAIDomains(doc(good)); err != nil {
		t.Fatalf("a good entry: %v", err)
	}
	bad := map[string][]byte{
		"lone star":                doc(entry("a-one", "pattern", "*")),
		"star label only":          doc(entry("a-one", "pattern", "*.amazonaws.com")),
		"suffix on a shared apex":  doc(entry("a-one", "suffix", "amazonaws.com")),
		"short literal on an apex": doc(entry("a-one", "suffix", "ai.amazonaws.com")),
		"two stars":                doc(entry("a-one", "pattern", "acme-*.*.example.com")),
		"star in exact":            doc(entry("a-one", "exact", "*.acme.example")),
		"star in suffix":           doc(entry("a-one", "suffix", "*.acme.example")),
		"public suffix":            doc(entry("a-one", "suffix", "co.uk")),
		"single label":             doc(entry("a-one", "suffix", "com")),
		"repeated key":             doc(good, entry("a-one", "exact", "api.acme.example")),
		"over 253 bytes":           doc(entry("a-one", "exact", strings.Repeat("a", 60)+"."+strings.Repeat("b", 60)+"."+strings.Repeat("c", 60)+"."+strings.Repeat("d", 60)+"."+strings.Repeat("e", 20)+".com")),
		"label over 63":            doc(entry("a-one", "exact", strings.Repeat("a", 64)+".example.com")),
		"upper case":               doc(entry("a-one", "exact", "API.acme.example")),
		"trailing dot":             doc(entry("a-one", "exact", "api.acme.example.")),
		"empty label":              doc(entry("a-one", "exact", "api..acme.example")),
		"bad key":                  doc(entry("A_one", "exact", "api.acme.example")),
		"unknown match":            doc(entry("a-one", "regex", "api.acme.example")),
		"unknown member":           []byte(`{"schema":"muster.ai-domains/1.0","version":"2027.01.1","entries":[],"extra":1}`),
		"bad version":              []byte(`{"schema":"muster.ai-domains/1.0","version":"2027.13.1","entries":[]}`),
		"newer major":              []byte(`{"schema":"muster.ai-domains/2.0","version":"2027.01.1","entries":[]}`),
		"source not https":         []byte(strings.Replace(string(doc(good)), "https://", "http://", 1)),
		"unknown category":         []byte(strings.Replace(string(doc(good)), "model-api", "toy", 1)),
	}
	for name, b := range bad {
		if _, err := ParseAIDomains(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var many []string
	for i := 0; i <= maxAIEntries; i++ {
		many = append(many, entry("k"+strings.Repeat("0", 3)+itoa(i), "exact", "h"+itoa(i)+".acme.example"))
	}
	if _, err := ParseAIDomains(doc(many...)); err == nil {
		t.Error("over 2000 entries accepted")
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestAIDomainsRetiredKeyResolves(t *testing.T) {
	b := []byte(`{"schema":"muster.ai-domains/1.0","version":"2027.01.1","entries":[
	 {"key":"old-api","match":"exact","domain":"api.old.example","provider":"old","category":"model-api","shared":false,"source":"https://example.com/x","confirmed":true,"retired":true}]}`)
	l, err := ParseAIDomains(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := l.Match("api.old.example"); ok {
		t.Error("a retired entry matches a new import")
	}
	if e, ok := l.Entry("old-api"); !ok || !e.Retired {
		t.Error("a retired key does not resolve")
	}
	if _, ok := l.Entry("gone"); ok {
		t.Error("an unknown key resolves")
	}
}

func TestAIDomainsAllConfirmed(t *testing.T) {
	if os.Getenv("MUSTER_RELEASE_CHECKS") == "" {
		t.Skip("release check: set MUSTER_RELEASE_CHECKS=1")
	}
	for _, e := range aiList(t).Entries {
		if !e.Confirmed {
			t.Errorf("%s: not read on its page yet", e.Key)
		}
	}
}

func TestAIDomainsCategoriesCount(t *testing.T) {
	l := aiList(t)
	for key, want := range map[string]bool{"anthropic-api": true, "github-copilot": true, "bedrock-agentcore": true,
		"chatgpt-app": false, "huggingface": false, "openrouter": false} {
		e, ok := l.Entry(key)
		if !ok || e.CountsForRule() != want {
			t.Errorf("%s: counts = %v", key, e.CountsForRule())
		}
	}
}

func FuzzDomainMatch(f *testing.F) {
	for _, s := range []string{"api.openai.com", "A.B.openai.azure.com.", "", "*", "a..b", strings.Repeat("a", 300), "api.openai.com\x00", "bedrock-runtime.x.amazonaws.com"} {
		f.Add(s)
	}
	b, _ := data.ReadFile("data/ai-domains.json")
	l, err := ParseAIDomains(b)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, s string) {
		e, ok := l.Match(s)
		n, valid := NormalizeName(s)
		if ok && !valid {
			t.Fatalf("an invalid name %q matched %s", s, e.Key)
		}
		if ok && strings.Contains(n, "*") {
			t.Fatal("a star matched")
		}
	})
}

func FuzzAIDomainsLoad(f *testing.F) {
	b, _ := data.ReadFile("data/ai-domains.json")
	f.Add(b)
	f.Add([]byte(`{"schema":"muster.ai-domains/1.0","version":"2027.01.1","entries":[{"key":"a","match":"pattern","domain":"*.*","provider":"p","category":"chat-app","shared":true,"source":"https://x.y/","confirmed":false}]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		l, err := ParseAIDomains(in)
		if err != nil {
			return
		}
		for _, e := range l.Entries {
			l.Match(e.Domain)
			l.Match(strings.ReplaceAll(e.Domain, "*", "x"))
		}
	})
}
