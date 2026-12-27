package scrub

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

func engine(t *testing.T) *redact.Engine {
	t.Helper()
	e, err := redact.Default()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func key(t *testing.T) redact.Key {
	t.Helper()
	k, err := redact.NewKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A token written with a JSON escape is invisible to the line pass; the
// structural pass sees the decoded value and replaces the string as written.
func TestStructuralCatchesEscapedToken(t *testing.T) {
	tok := tokens.Shapes["github-classic"].Good(3)
	escaped := `\u0067` + tok[1:]
	src := []byte("{\n  \"command\": \"run " + escaped + "\"\n}\n")
	out := File(engine(t), src, "json", key(t), parse.Limits{})
	if out.Drop != "" {
		t.Fatalf("dropped: %s", out.Drop)
	}
	if out.Textual != 0 || out.Structural != 1 {
		t.Fatalf("textual %d structural %d, want 0 and 1", out.Textual, out.Structural)
	}
	if bytes.Contains(out.Text, []byte(tok[4:])) || !bytes.Contains(out.Text, []byte(redact.PlaceholderPrefix)) {
		t.Fatalf("token survived: %q", out.Text)
	}
}

// A secret under a secret-like key that is not where the parser says, as
// written, cannot be replaced, so the file is not kept.
func TestUnresolvedDropsFile(t *testing.T) {
	src := []byte("token: |\n  " + tokens.Fill(20, tokens.Alpha, 1) + "\n  " + tokens.Fill(20, tokens.Alpha, 2) + "\n")
	out := File(engine(t), src, "yaml", key(t), parse.Limits{})
	if out.Drop != DropUnresolved || out.Text != nil {
		t.Fatalf("drop %q text %q", out.Drop, out.Text)
	}
}

func TestSingleQuotedYAMLRaw(t *testing.T) {
	v := tokens.Fill(24, tokens.Alpha, 4)
	src := []byte("api_key: 'it''s " + v + "'\nname: x\n")
	tr := parse.Parse(parse.YAML, src, parse.Limits{})
	if tr.Tree == nil {
		t.Fatal(tr.Refusal)
	}
	var raw string
	for _, sv := range Values(tr.Tree, src) {
		if sv.Key == "api_key" {
			raw = sv.Raw
		}
	}
	if raw != "'it''s "+v+"'" {
		t.Fatalf("raw %q", raw)
	}
}

func TestMapKeysAreChecked(t *testing.T) {
	tok := tokens.Shapes["anthropic"].Good(5)
	src := []byte(`{"servers": {"` + `\u0073` + tok[1:] + `": 1}}`)
	out := Structural(engine(t), src, "json", key(t), parse.Limits{})
	if out.Drop == "" && bytes.Contains(out.Text, []byte(tok[1:])) {
		t.Fatalf("a token used as a key survived: %q", out.Text)
	}
}

func TestTextFormatIsTextualOnly(t *testing.T) {
	out := File(engine(t), []byte("plain words\n"), "text", key(t), parse.Limits{})
	if out.Drop != "" || out.Parsed || string(out.Text) != "plain words\n" {
		t.Fatalf("%+v", out)
	}
}

func TestNotTextDropped(t *testing.T) {
	out := File(engine(t), []byte("a\x00b"), "json", key(t), parse.Limits{})
	if out.Drop != DropNotText {
		t.Fatalf("%+v", out)
	}
}

func TestFirstChangedLine(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"x\ny\n", "x\ny\n", 0}, {"x\ny\n", "x\nz\n", 2}, {"x\n", "x\ny", 2}} {
		if got := FirstChangedLine([]byte(c.a), []byte(c.b)); got != c.want {
			t.Errorf("%q %q: %d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestSecretNoteCarriesNoValue(t *testing.T) {
	n := SecretNote("~alice/.claude.json", 4, 2)
	if n.Rule != "MS-903" || n.Line != 4 || strings.Contains(n.Message.Raw(), "MUSTER") {
		t.Fatalf("%+v", n)
	}
}

// The line pass replaces a value only up to a space, comma or quote.
func TestRestOfACutValueIsRedacted(t *testing.T) {
	rest := strings.Repeat("q", 11)
	for _, value := range []string{"Basic " + rest, "Bearer " + rest, "token " + rest + rest, "abcdef " + rest, "abcdef," + rest, "abcdef}" + rest} {
		for format, src := range map[string]string{
			"json": `{"headers":{"Authorization":"` + value + `"}}`,
			"yaml": "headers:\n  Authorization: \"" + value + "\"\n",
			"toml": "[headers]\nAuthorization = \"" + value + "\"\n",
		} {
			out := File(engine(t), []byte(src), format, key(t), parse.Limits{})
			if out.Drop != "" || strings.Contains(string(out.Text), rest) {
				t.Errorf("%s %q: drop %q, text %s", format, value, out.Drop, out.Text)
			}
			again := File(engine(t), out.Text, format, key(t), parse.Limits{})
			if !bytes.Equal(again.Text, out.Text) {
				t.Errorf("%s %q: changed again to %s", format, value, again.Text)
			}
		}
	}
}

func TestSchemeBeforeAVariableIsKept(t *testing.T) {
	for _, value := range []string{"Bearer ${TOKEN}", "bearer $TOKEN", "Token ${env:TOKEN}", "Basic ${input:basic}"} {
		for format, src := range map[string]string{
			"json": `{"headers":{"Authorization":"` + value + `"}}`,
			"yaml": "headers:\n  Authorization: " + value + "\n",
			"toml": "[headers]\nAuthorization = \"" + value + "\"\n",
		} {
			if out := File(engine(t), []byte(src), format, key(t), parse.Limits{}); string(out.Text) != src {
				t.Errorf("%s %q: %s", format, value, out.Text)
			}
		}
	}
	rest := strings.Repeat("q", 11)
	for _, value := range []string{"Bearer ${TOKEN:-" + rest + "}", "Bearer ${TOKEN}" + rest, "Bearer ${TOKEN} " + rest, "Bearer " + rest + " ${TOKEN}", rest + " ${TOKEN}", rest + " Bearer ${TOKEN}"} {
		src := `{"headers":{"Authorization":"` + value + `"}}`
		if out := File(engine(t), []byte(src), "json", key(t), parse.Limits{}); strings.Contains(string(out.Text), rest) {
			t.Errorf("%q kept: %s", value, out.Text)
		}
	}
}

func TestSchemeBeforeAPlaceholderIsKept(t *testing.T) {
	token := tokens.Shapes["openai-project"].Good(3)
	ph := string(key(t).Placeholder([]byte(token)))
	for _, scheme := range []string{"Bearer", "bearer", "Token", "token", "Basic", "basic"} {
		written, want := scheme+" "+token, scheme+" "+ph
		for format, src := range map[string]string{
			"json": `{"headers":{"Authorization":"` + written + `"}}`,
			"yaml": "headers:\n  Authorization: " + written + "\n",
			"toml": "[headers]\nAuthorization = \"" + written + "\"\n",
		} {
			out := File(engine(t), []byte(src), format, key(t), parse.Limits{})
			if out.Structural != 0 || string(out.Text) != strings.Replace(src, written, want, 1) {
				t.Errorf("%s %s: %d structural: %s", format, scheme, out.Structural, out.Text)
			}
		}
	}
	rest := strings.Repeat("q", 11)
	for _, value := range []string{"Bearer " + ph + " " + rest, "Bearer " + ph + rest, "Bearer " + rest + " " + ph, "Bearer  " + rest + ph, rest + " Bearer " + ph} {
		src := `{"headers":{"Authorization":"` + value + `"}}`
		if out := File(engine(t), []byte(src), "json", key(t), parse.Limits{}); strings.Contains(string(out.Text), rest) {
			t.Errorf("%q kept: %s", value, out.Text)
		}
	}
}

// A file that no longer parses is lost to the census with everything in it.
func TestRedactedFileStillParses(t *testing.T) {
	first, second := strings.Repeat("q", 11), strings.Repeat("w", 11)
	value := first + " " + second
	for name, c := range map[string]struct {
		f        parse.Format
		src, val string
	}{
		"json":               {parse.JSON5, `{"password": "` + value + `", "keep": "", "name": "x"}`, value},
		"json escaped":       {parse.JSON5, `{"password": "` + first + `\n` + second + `", "keep": ""}`, first},
		"json5 single":       {parse.JSON5, `{password: '` + value + `', keep: ''}`, value},
		"toml":               {parse.TOML, "password = \"" + value + "\"\nkeep = \"\"\n", value},
		"toml literal":       {parse.TOML, "password = '" + value + "'\nkeep = ''\n", value},
		"toml triple":        {parse.TOML, "password = \"\"\"" + value + "\"\"\"\nkeep = \"\"\n", value},
		"toml triple single": {parse.TOML, "password = '''" + value + "'''\nkeep = ''\n", value},
		"toml triple lines":  {parse.TOML, "password = \"\"\"\n" + value + "\"\"\"\nkeep = \"\"\n", value},
		"yaml":               {parse.YAML, "password: \"" + value + "\"\nkeep: \"\"\n", value},
		"yaml single":        {parse.YAML, "password: '" + value + "'\nkeep: ''\n", value},
		"yaml plain":         {parse.YAML, "password: " + value + "\nkeep: \"\"\n", value},
		"env":                {parse.Env, "PASSWORD=\"" + value + "\"\nKEEP=\"\"\n", value},
	} {
		format := string(c.f)
		if c.f == parse.JSON5 {
			format = "json"
		}
		out := File(engine(t), []byte(c.src), format, key(t), parse.Limits{})
		if out.Drop == DropUnresolved {
			continue // nothing is kept, so nothing leaks
		}
		text := string(out.Text)
		if out.Drop != "" || strings.Contains(text, c.val) || strings.Contains(text, second) {
			t.Errorf("%s: drop %q, text %q", name, out.Drop, text)
			continue
		}
		res := parse.Parse(c.f, out.Text, parse.Limits{})
		if res.Tree == nil {
			t.Errorf("%s: no longer parses: %q", name, text)
			continue
		}
		var empty bool
		for _, v := range Values(res.Tree, out.Text) {
			empty = empty || strings.EqualFold(v.Key, "keep") && v.Value == ""
		}
		if !empty {
			t.Errorf("%s: another value changed: %q", name, text)
		}
	}
}
