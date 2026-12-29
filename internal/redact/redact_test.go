package redact

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

var placeholderRE = regexp.MustCompile(`^MUSTER-REDACTED-l(8|16|32|64|128|x)-(b[0-9a-f]{11}|[0-9a-f]{12}|none)$`)

func TestFingerprintKnownValue(t *testing.T) {
	k := testKey(t)
	// Reference values from an independent HMAC-SHA256 implementation.
	if got := k.Fingerprint([]byte("example-secret-value")); got != "816899f0958f" {
		t.Errorf("fingerprint = %s", got)
	}
	if got := k.Fingerprint(nil); got != "3a385da7b224" {
		t.Errorf("empty fingerprint = %s", got)
	}
	if got := string(k.Placeholder([]byte("example-secret-value"))); got != "MUSTER-REDACTED-l32-816899f0958f" {
		t.Errorf("placeholder = %s", got)
	}
}

func TestKeySizes(t *testing.T) {
	if _, err := NewKey(nil); err == nil {
		t.Error("empty key accepted")
	}
	if _, err := NewKey(make([]byte, sha256.BlockSize+1)); err == nil {
		t.Error("over-long key accepted")
	}
	s, err := NewBundleSalt(bytes.NewReader(make([]byte, 32)))
	if err != nil || !s.Salted() {
		t.Fatal("salt", err)
	}
	if fp := s.Fingerprint([]byte("x")); len(fp) != 12 || fp[0] != 'b' {
		t.Errorf("salted fingerprint %q", fp)
	}
	if _, err := NewBundleSalt(bytes.NewReader(make([]byte, 31))); err == nil {
		t.Error("short salt accepted")
	}
}

func TestLenClass(t *testing.T) {
	for n, want := range map[int]string{0: "l8", 8: "l8", 9: "l16", 16: "l16", 17: "l32", 32: "l32", 33: "l64", 64: "l64", 65: "l128", 128: "l128", 129: "lx", 5000: "lx"} {
		if got := LenClass(n); got != want {
			t.Errorf("LenClass(%d) = %s, want %s", n, got, want)
		}
	}
}

func TestPlaceholderMatchesNoShape(t *testing.T) {
	e := mustEngine(t)
	salt, _ := NewBundleSalt(bytes.NewReader(bytes.Repeat([]byte{7}, 32)))
	for _, k := range []Key{testKey(t), salt} {
		for _, n := range []int{1, 8, 9, 16, 17, 32, 33, 64, 65, 128, 129, 400} {
			for seed := range 50 {
				ph := k.Placeholder([]byte(fill(n, fillAlpha, seed)))
				if !placeholderRE.Match(ph) {
					t.Fatalf("placeholder %s outside its alphabet", ph)
				}
				if e.MatchesShape(ph) {
					t.Fatalf("placeholder %s matches a shape", ph)
				}
				for _, ctx := range []string{"%s", "token: %s", "Bearer %s", "https://u:%s@example.com", "https://example.com/?key=%s"} {
					in := fmt.Sprintf(ctx, ph)
					if r := e.Textual([]byte(in), k); string(r.Text) != in {
						t.Fatalf("placeholder in %q changed to %q", in, r.Text)
					}
				}
			}
		}
	}
	none := []byte(PlaceholderPrefix + "l8-none")
	if !placeholderRE.Match(none) || e.MatchesShape(none) {
		t.Error("the no-hash placeholder")
	}
}

func TestShapeVectors(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	for _, s := range e.shapes {
		v, ok := vectors[s.name]
		if !ok {
			t.Errorf("shape %s has no test vector", s.name)
			continue
		}
		for seed := range 5 {
			good, short := v.Good(seed), v.Short(seed)
			if got := s.re.FindString(good); got != good {
				t.Errorf("%s: %q caught as %q", s.name, good, got)
			}
			if got := s.re.FindString(short + " "); got != "" {
				t.Errorf("%s: one byte short still caught: %q", s.name, got)
			}
			for _, ctx := range []string{"%s", "x %s y", "\"%s\"", "url=https://example.com/a%s", "%s\r"} {
				in := fmt.Sprintf(ctx, good)
				r := e.Textual([]byte(in), k)
				_, secret, _, _ := splitShape(s.kind, []byte(good))
				if bytes.Contains(r.Text, []byte(good)) || len(secret) >= 8 && bytes.Contains(r.Text, secret) {
					t.Errorf("%s: secret survives in %q", s.name, r.Text)
				}
				if !bytes.Contains(r.Text, []byte(PlaceholderPrefix)) || r.Redactions == 0 {
					t.Errorf("%s: no placeholder in %q", s.name, r.Text)
				}
			}
		}
	}
	for name := range vectors {
		if !contains(e.Shapes(), name) {
			t.Errorf("vector %s has no shape", name)
		}
	}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func TestSameSecretSamePlaceholder(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	tok := vectors["github-classic"].Good(3)
	in := "a: " + tok + "\nb: x(" + tok + ")\n"
	r := e.Textual([]byte(in), k)
	ph := string(k.Placeholder([]byte(tok)))
	if strings.Count(string(r.Text), ph) != 2 || r.Redactions != 2 {
		t.Errorf("got %q (%d)", r.Text, r.Redactions)
	}
}

func TestLongerMatchFirst(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	// The shorter token is a prefix of the longer one. Replacing it first
	// would leave the longer token's tail in clear.
	short := vectors["openai-legacy"].Good(1)
	long := short + fill(20, fillAlpha, 9)
	r := e.Textual([]byte(short+" "+long+"\n"), k)
	if bytes.Contains(r.Text, []byte(long[len(short):])) {
		t.Errorf("tail of the longer token survives: %q", r.Text)
	}
}

func TestKeyValue(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	ph := func(s string) string { return string(k.Placeholder([]byte(s))) }
	cases := []struct{ in, want string }{
		{"api_key: abcd1234", "api_key: " + ph("abcd1234")},
		{"  password = 'hunter22'", "  password = '" + ph("hunter22") + "'"},
		{`{"token":"abcd1234"}`, `{"` + "token" + `":"` + ph("abcd1234") + `"}`},
		{"export GITHUB_TOKEN=abcd1234", "export GITHUB_TOKEN=" + ph("abcd1234")},
		{"Api.Key=abcd1234", "Api.Key=" + ph("abcd1234")},
		{"api-key:\tabcd1234", "api-key:\t" + ph("abcd1234")},
		{"x, db_password: s3cr3t!x", "x, db_password: " + ph("s3cr3t!x")},
		{"key_id: abcd1234", "key_id: " + ph("abcd1234")},
		{"https://example.com/cb?client_secret=abcd1234&x=1", "https://example.com/cb?client_secret=" + ph("abcd1234&x=1")},
		{"Server=db;User Id=app;Password=Pa55word;", "Server=db;User Id=app;Password=" + ph("Pa55word;")},
		{`"auth": "dXNlcjpwYXNz"`, `"auth": "` + ph("dXNlcjpwYXNz") + `"`},
		{"password=${DB_PASS}", "password=${DB_PASS}"},
		{"password: $DB_PASS", "password: $DB_PASS"},
		{"token: env:FOO_TOKEN", "token: env:FOO_TOKEN"},
		{"token: op://vault/item", "token: op://vault/item"},
		{"password: ********", "password: ********"},
		{"password: xxxx", "password: xxxx"},
		{"token: true", "token: true"},
		{"secret: none", "secret: none"},
		{"pwd: abc", "pwd: abc"},
		{"public_key: abcd1234", "public_key: abcd1234"},
		{"max_tokens: 4096", "max_tokens: 4096"},
		{"monkey: abcd1234", "monkey: abcd1234"},
		{"tokens: abcd1234", "tokens: abcd1234"},
		{"xtoken: abcd1234", "xtoken: abcd1234"},
	}
	for _, c := range cases {
		if got := string(e.Textual([]byte(c.in), k).Text); got != c.want {
			t.Errorf("%q\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

func TestIsSecretKey(t *testing.T) {
	e := mustEngine(t)
	for name, want := range map[string]bool{
		"api_key": true, "API-KEY": true, "Api.Key": true, "my_token": true, "session": true,
		"OPENAI_API_KEY": true, "x_credentials": true, "public_key": false, "Public-Key": false,
		"max_tokens": false, "keys": false, "monkey": false, "name": false, "keychain": false,
		"botToken": true, "appToken": true, "accessToken": true, "refreshToken": true, "clientSecret": true,
		"signingSecret": true, "privateKey": true, "secretAccessKey": true, "xbotToken": false, "tokenizer": false,
	} {
		if got := e.IsSecretKey(name); got != want {
			t.Errorf("IsSecretKey(%q) = %v", name, got)
		}
	}
}

func TestPEM(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	body1, body2 := fill(64, fillAlpha, 1), fill(64, fillAlpha, 2)
	block := func(body, nl string) string {
		return tokens.Begin("RSA ") + nl + body + nl + fill(20, fillAlpha, 5) + nl + tokens.End("RSA ")
	}
	p1, p2 := string(k.Placeholder([]byte(body1))), string(k.Placeholder([]byte(body2)))
	cases := []struct{ in, want string }{
		{"a\n" + block(body1, "\n") + "\nb\n", "a\n" + p1 + "\n" + p1 + "\n" + p1 + "\n" + p1 + "\nb\n"},
		{block(body1, "\r\n") + "\r\n", p1 + "\r\n" + p1 + "\r\n" + p1 + "\r\n" + p1 + "\r\n"},
		{`key: "` + block(body2, "\n") + `" tail`, `key: "` + p2 + "\n" + p2 + "\n" + p2 + "\n" + p2 + `" tail`},
		{"x " + tokens.Begin("") + body1 + tokens.End("") + " y",
			"x " + string(k.Placeholder([]byte(tokens.Begin("")+body1+tokens.End("")))) + " y"},
		{tokens.Begin("OPENSSH ") + "\n" + body1 + "\nrest", p1 + "\n" + p1 + "\n" + p1},
		{"-----BEGIN CERTIFICATE-----\n" + body1 + "\n-----END CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\n" + body1 + "\n-----END CERTIFICATE-----\n"},
	}
	for i, c := range cases {
		r := e.Textual([]byte(c.in), k)
		if string(r.Text) != c.want {
			t.Errorf("case %d\n got %q\nwant %q", i, r.Text, c.want)
		}
		if i < 5 && (bytes.Contains(r.Text, []byte(body1)) || bytes.Contains(r.Text, []byte(body2))) {
			t.Errorf("case %d: key body survives", i)
		}
	}
	if p1 == p2 {
		t.Error("two keys share a fingerprint")
	}
}

func TestCRLFAndBOM(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	in := "\ufeffapi_key: abcd1234\r\nname: x\r\n"
	want := "\ufeffapi_key: " + string(k.Placeholder([]byte("abcd1234"))) + "\r\nname: x\r\n"
	if got := string(e.Textual([]byte(in), k).Text); got != want {
		t.Errorf("got %q", got)
	}
}

func TestNotTextSkipped(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	for _, in := range []string{"a\x00b", "a\xffb", "\xed\xa0\x80", "\xc0\xaf", "\xf4\x90\x80\x80"} {
		if r := e.Textual([]byte(in), k); r.Skipped != SkipNotText || r.Text != nil {
			t.Errorf("%q not skipped", in)
		}
	}
}

// corpus builds hostile lines: tokens in URLs, quotes, escapes, base64-ish
// runs, split across lines, repeated, next to placeholders.
func corpus(seed int) []string {
	r := rand.New(rand.NewPCG(uint64(seed), 1))
	toks := allTokens(seed)
	keys := []string{"api_key", "token", "Authorization", "password", "x-api-key", "client_secret", "public_key", "max_tokens", "name"}
	seps := []string{": ", "=", " = ", "\":\"", "': '", ":\t", "="}
	wraps := []string{"%s", "\"%s\"", "'%s'", "https://example.com/v1?key=%s&x=1", "https://user:%s@example.com", "Bearer %s", "%s\\n", "\\\"%s\\\"", "%s%s", "%s,%s", "[%s]"}
	var out []string
	for range 200 {
		var b strings.Builder
		for range 1 + r.IntN(4) {
			tok := toks[r.IntN(len(toks))]
			switch r.IntN(4) {
			case 0:
				b.WriteString(keys[r.IntN(len(keys))] + seps[r.IntN(len(seps))])
			case 1:
				b.WriteString(fill(1+r.IntN(30), fillAlpha+"+/=_-.:", r.IntN(100)))
			}
			w := wraps[r.IntN(len(wraps))]
			b.WriteString(strings.ReplaceAll(w, "%s", tok))
			b.WriteString([]string{" ", "\n", "\r\n", "", "\t", ","}[r.IntN(6)])
		}
		out = append(out, b.String())
	}
	return out
}

func TestRedactionIdempotent(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	for seed := range 20 {
		for _, in := range corpus(seed) {
			r := e.Textual([]byte(in), k)
			if r.Skipped != "" {
				continue
			}
			once := r.Text
			twice := e.Textual(once, k)
			if !bytes.Equal(once, twice.Text) {
				t.Fatalf("not idempotent:\n in %q\n 1st %q\n 2nd %q", in, once, twice.Text)
			}
			checkNoShape(t, e, in, once)
		}
	}
}

// checkNoShape fails when a token shape or an unkept key-value pair is left
// in redacted text.
func checkNoShape(t testing.TB, e *Engine, in string, out []byte) {
	t.Helper()
	for _, s := range e.shapes {
		for _, m := range s.re.FindAll(out, -1) {
			_, secret, _, ok := splitShape(s.kind, m)
			if ok && !bytes.HasPrefix(secret, []byte(PlaceholderPrefix)) {
				t.Fatalf("shape %s survives: %q\n in %q\nout %q", s.name, m, in, out)
			}
		}
	}
	for line := range bytes.SplitSeq(out, []byte("\n")) {
		for _, m := range e.kv.FindAll(line, -1) {
			key, v := splitKV(m)
			if v >= 0 && e.IsSecretKey(key) && !e.KeepValue(string(m[v:])) {
				t.Fatalf("key-value survives: %q\n in %q\nout %q", m, in, out)
			}
		}
	}
}

func TestShapesPortableSubset(t *testing.T) {
	r, err := catalog.RedactionRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range r.Shapes {
		if err := CheckPortable(s.Pattern, false); err != nil {
			t.Errorf("%s: %v", s.Name, err)
		}
	}
	if err := CheckPortable(KVPattern(r.Keys), true); err != nil {
		t.Errorf("key-value rule: %v", err)
	}
	for _, bad := range []string{`a\d`, `a.b`, `[^a]`, `[[:alpha:]]`, `[:a]`, `[[.a.]]`, `[a[=a=]]`, `a{256}`, `a{2,300}`, `a*?`, `a+*`, `a{2}?`, `(?i)a`, `a$`, `b^a`, `[a-Z]`, `[z-a]`, `[]a]`, `(a|)`, `(|a)`, `()`, `(a`, `a)`, `[a`, "\u00e9", `a{x}`, `*a`, `a||b`} {
		if CheckPortable(bad, false) == nil {
			t.Errorf("CheckPortable accepted %q", bad)
		}
	}
	for _, good := range []string{`a{0,255}`, `[A-Za-z0-9._-]{4,}`, `(ab|cd)+x?`, "[ \t]*"} {
		if err := CheckPortable(good, false); err != nil {
			t.Errorf("CheckPortable refused %q: %v", good, err)
		}
	}
	if CheckPortable(`^a`, false) == nil || CheckPortable(`(^|b)a`, true) != nil {
		t.Error("caret handling")
	}
}

// TestShapesSameUnderPOSIX checks that leftmost-first matching (as in .NET)
// and leftmost-longest matching (as in grep) find the same matches.
func TestShapesSameUnderPOSIX(t *testing.T) {
	r, _ := catalog.RedactionRules()
	pats := []string{KVPattern(r.Keys)}
	for _, s := range r.Shapes {
		pats = append(pats, s.Pattern)
	}
	var lines []string
	for seed := range 10 {
		lines = append(lines, corpus(seed)...)
		for _, v := range vectors {
			lines = append(lines, v.Good(seed), v.Short(seed))
		}
	}
	rnd := rand.New(rand.NewPCG(42, 42))
	pieces := []string{"sk-", "ant-", "proj-", "_key", "_token", "token", "key", "Bearer ", "://", ":", "@", "=", "?", "&", "\"", "'", " ", "\t", ".", "eyJ", "ghp_", "AKIA", "_credential", "_credentials", "s", "xoxb-", "_pa", "ss", "word", "1//", "ya29"}
	for range 10000 {
		var b strings.Builder
		for range 1 + rnd.IntN(12) {
			if rnd.IntN(3) == 0 {
				b.WriteString(fill(1+rnd.IntN(45), fillAlpha+"_-./+=~", rnd.IntN(1000)))
			} else {
				b.WriteString(pieces[rnd.IntN(len(pieces))])
			}
		}
		lines = append(lines, b.String())
	}
	for _, p := range pats {
		first, long := regexp.MustCompile(p), regexp.MustCompilePOSIX(p)
		for _, line := range lines {
			for l := range strings.SplitSeq(line, "\n") {
				a, b := first.FindAllString(l, -1), long.FindAllString(l, -1)
				if fmt.Sprint(a) != fmt.Sprint(b) {
					t.Fatalf("pattern %q on %q:\n first %q\n longest %q", p, l, a, b)
				}
			}
		}
	}
}

func TestStructural(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	tok := vectors["anthropic"].Good(4)
	escaped := strings.Replace(tok, "-", `\u002d`, 1)
	text := `{"auth": {"password": "has space 1234", "note": "` + escaped + `", "name": "box", "pwd": "abc"}, "list": ["MUSTER-REDACTED-l8-0123456789ab"]}`
	values := []StringValue{
		{Key: "password", Value: "has space 1234", Raw: `"has space 1234"`},
		{Key: "note", Value: tok, Raw: `"` + escaped + `"`},
		{Key: "name", Value: "box", Raw: `"box"`},
		{Key: "pwd", Value: "abc", Raw: `"abc"`},
		{Key: "", Value: "MUSTER-REDACTED-l8-0123456789ab", Raw: `"MUSTER-REDACTED-l8-0123456789ab"`},
		{Key: "token", Value: "gone-from-text", Raw: `"gone-from-text"`},
	}
	r := e.Structural([]byte(text), values, k)
	want := `{"auth": {"password": "` + string(k.Placeholder([]byte("has space 1234"))) + `", "note": "` + string(k.Placeholder([]byte(tok))) + `", "name": "box", "pwd": "abc"}, "list": ["MUSTER-REDACTED-l8-0123456789ab"]}`
	if string(r.Text) != want {
		t.Errorf("got  %s\nwant %s", r.Text, want)
	}
	if r.Redactions != 2 || r.Unresolved != 1 {
		t.Errorf("redactions %d unresolved %d", r.Redactions, r.Unresolved)
	}
}

func TestStructuralNested(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	tok := vectors["github-classic"].Good(2)
	nested := `{\"api_key\": \"abcd1234\"}`
	b64 := base64.StdEncoding.EncodeToString([]byte("user:" + tok))
	pemJSON := tokens.Begin("") + `\n` + fill(40, fillAlpha, 3) + `\n` + tokens.End("")
	text := `{"blob": "` + nested + `", "auths": {"r.example.com": {"auth": "` + b64 + `"}}, "sa": "` + pemJSON + `", "plain": "` + base64.StdEncoding.EncodeToString([]byte("just some text here")) + `"}`
	values := []StringValue{
		{Key: "blob", Value: `{"api_key": "abcd1234"}`, Raw: `"` + nested + `"`},
		{Key: "auth", Value: b64, Raw: `"` + b64 + `"`},
		{Key: "sa", Value: strings.ReplaceAll(pemJSON, `\n`, "\n"), Raw: `"` + pemJSON + `"`},
		{Key: "plain", Value: base64.StdEncoding.EncodeToString([]byte("just some text here"))},
	}
	r := e.Structural([]byte(text), values, k)
	for _, gone := range []string{"abcd1234", b64, fill(40, fillAlpha, 3)} {
		if strings.Contains(string(r.Text), gone) {
			t.Errorf("%q survives in %s", gone, r.Text)
		}
	}
	plain := base64.StdEncoding.EncodeToString([]byte("just some text here"))
	if r.Redactions != 3 || r.Unresolved != 0 || !strings.Contains(string(r.Text), plain) {
		t.Errorf("redactions %d unresolved %d: %s", r.Redactions, r.Unresolved, r.Text)
	}
}

func FuzzRedactLine(f *testing.F) {
	for _, s := range corpus(1)[:40] {
		f.Add(s)
	}
	f.Add(tokens.Begin("RSA ") + "\nabc\n")
	e := mustEngine(f)
	k := testKey(f)
	f.Fuzz(func(t *testing.T, in string) {
		r := e.Textual([]byte(in), k)
		if r.Skipped != "" {
			return
		}
		again := e.Textual(r.Text, k)
		if !bytes.Equal(r.Text, again.Text) {
			t.Fatalf("not idempotent:\n in %q\n 1st %q\n 2nd %q", in, r.Text, again.Text)
		}
		checkNoShape(t, e, in, r.Text)
	})
}

func TestStructuralKeepsOnlyASchemeAndOneVariable(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	rest := strings.Repeat("q", 11)
	for value, kept := range map[string]bool{
		"Bearer ${TOKEN}":                true,
		rest + " Bearer ${TOKEN}":        false,
		"Bearer ${TOKEN} " + rest:        false,
		"Bearer ${NAME:-" + rest + "}":   false,
		"Bearer ${TOKEN}${OTHER}" + rest: false,
	} {
		text := `{"Authorization": "` + value + `"}`
		r := e.Structural([]byte(text), []StringValue{{Key: "Authorization", Value: value, Raw: `"` + value + `"`}}, k)
		if (string(r.Text) == text) != kept {
			t.Errorf("%q: %s", value, r.Text)
		}
	}
}

func TestStructuralChecksKeys(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	tok := vectors["github-classic"].Good(3)
	b64 := base64.StdEncoding.EncodeToString([]byte("user:" + tok))
	escaped := strings.Replace(tok, "_", "\x5cu005f", 1)
	text := `{"` + b64 + `": true, "` + escaped + `": 1, "token": ""}`
	values := []StringValue{
		{Key: b64},
		{Key: tok},
		{Key: "token", Value: "", Raw: `""`},
	}
	r := e.Structural([]byte(text), values, k)
	want := `{"` + string(k.Placeholder([]byte(b64))) + `": true, "` + escaped + `": 1, "token": ""}`
	if string(r.Text) != want {
		t.Errorf("got  %s\nwant %s", r.Text, want)
	}
	if r.Redactions != 1 || r.Unresolved != 1 {
		t.Errorf("redactions %d unresolved %d", r.Redactions, r.Unresolved)
	}
}
