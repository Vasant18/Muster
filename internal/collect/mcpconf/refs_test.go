package mcpconf_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

func TestEditorReferenceForms(t *testing.T) {
	for _, x := range []struct {
		key, value string
		want       mcpconf.Value
		kind       mcpconf.RefKind
	}{
		{"API_KEY", "${file:/home/u/.config/acme/key}", mcpconf.Reference, mcpconf.RefFile},
		{"Authorization", "Bearer ${file:C:\\Users\\u\\token.txt}", mcpconf.Reference, mcpconf.RefFile},
		{"REGION", "${file:/home/u/.config/acme/api_key}", mcpconf.Reference, mcpconf.RefFile}, // the file is named like a secret
		{"REGION", "${file:/etc/region}", mcpconf.NotSecret, mcpconf.RefFile},
		{"API_KEY", "${{ inputs.API_KEY }}", mcpconf.Reference, mcpconf.RefInput},
		{"API_KEY", "${{inputs.api_key}}", mcpconf.Reference, mcpconf.RefInput},
		{"REGION", "${{ inputs.API_TOKEN }}", mcpconf.Reference, mcpconf.RefInput},
		{"REGION", "${{ inputs.REGION }}", mcpconf.NotSecret, mcpconf.RefInput},
		{"API_KEY", "${{ secrets.ACME }}", mcpconf.Reference, mcpconf.RefVariable},
		{"API_KEY", "${env:ACME_KEY}", mcpconf.Reference, mcpconf.RefVariable},
		{"API_KEY", "literal-value-here", mcpconf.Literal, mcpconf.RefNone},
		// a secret with a reference glued on is still a literal
		{"API_KEY", "abcdefghij${file:/x}", mcpconf.Literal, mcpconf.RefNone},
		{"API_KEY", "abcdefghij${{ inputs.X }}", mcpconf.Literal, mcpconf.RefNone},
		// forms that look alike but are not references
		{"API_KEY", "${{ inputs.a.b }}", mcpconf.Literal, mcpconf.RefNone},
		{"API_KEY", "${{ input.X }}", mcpconf.Literal, mcpconf.RefNone},
		{"API_KEY", "${files:/x}", mcpconf.Literal, mcpconf.RefNone},
		{"API_KEY", "${file:}", mcpconf.Literal, mcpconf.RefNone},
		{"API_KEY", "${file:/unclosed", mcpconf.Literal, mcpconf.RefNone},
	} {
		got, _ := mcpconf.Classify(x.key, x.value)
		if got != x.want {
			t.Errorf("Classify(%q, %q) = %d, want %d", x.key, x.value, got, x.want)
		}
		if k := mcpconf.ReferenceKind(x.value); k != x.kind {
			t.Errorf("ReferenceKind(%q) = %d, want %d", x.value, k, x.kind)
		}
	}
}

func TestFileReferencePathIsCapped(t *testing.T) {
	p, cut, ok := mcpconf.FileReference("${file:/home/u/key}")
	if !ok || cut || p != "/home/u/key" {
		t.Errorf("short path: %q %v %v", p, cut, ok)
	}
	if mcpconf.MaxRefPath != 255 {
		t.Errorf("the cap is %d bytes", mcpconf.MaxRefPath)
	}
	long := "/" + strings.Repeat("d/", 300)
	p, cut, ok = mcpconf.FileReference("${file:" + long + "}")
	if !ok || !cut || len(p) != 255 {
		t.Errorf("long path: %d bytes, cut %v, ok %v", len(p), cut, ok)
	}
	// The cap never splits a character.
	wide := "/" + strings.Repeat("\u00e9", 200)
	p, cut, _ = mcpconf.FileReference("${file:" + wide + "}")
	if !cut || len(p) > mcpconf.MaxRefPath || strings.ContainsRune(p, '\uFFFD') || len(p)%2 != 1 {
		t.Errorf("wide path: %d bytes, cut %v", len(p), cut)
	}
	for _, v := range []string{"plain", "${env:X}", "${{ inputs.X }}", "${file:}", "x${file:/a}", "${file:/a}b}", "${file:/a}${file:/b}"} {
		if _, _, ok := mcpconf.FileReference(v); ok {
			t.Errorf("%q is not only a file reference", v)
		}
	}
}

func TestEditorReferencesInMapsAreCredentialsByPlace(t *testing.T) {
	long := strings.Repeat("a", 5000)
	for _, tc := range []struct {
		doc   string
		place model.Place
	}{
		{`{"mcpServers": {"a": {"command": "x", "env": {"API_KEY": "${file:/home/u/k}"}}}}`, model.PlaceReference},
		{`{"mcpServers": {"a": {"url": "https://example.com/mcp", "headers": {"Authorization": "Bearer ${file:/home/u/k}"}}}}`, model.PlaceReference},
		{`{"mcpServers": {"a": {"command": "x", "env": {"API_KEY": "${{ inputs.K }}"}}}}`, model.PlaceEnvReference},
		{`{"mcpServers": {"a": {"url": "https://example.com/mcp", "headers": {"X-Api-Key": "${{ inputs.K }}"}}}}`, model.PlaceHeaderReference},
		{`{"mcpServers": {"a": {"command": "x", "env": {"API_KEY": "${file:/` + long + `}"}}}}`, model.PlaceReference},
	} {
		es := servers(t, tc.doc)
		if len(es) != 1 || len(es[0].Creds) != 1 {
			t.Fatalf("%.80s: %d servers", tc.doc, len(es))
		}
		cr := es[0].Creds[0]
		if cr.Place != tc.place || cr.Fingerprint != "" || cr.LengthClass != "" {
			t.Errorf("%.80s: place %s, record %+v", tc.doc, cr.Place, cr)
		}
		// No part of the referenced path is in the record.
		if strings.Contains(cr.KeyName.Raw(), "/") || strings.Contains(cr.KeyName.Raw(), "file:") {
			t.Errorf("key name %q", cr.KeyName.Raw())
		}
		for _, e := range cr.Evidence {
			if strings.Contains(e.Pointer.Raw(), "file:") || len(e.Pointer.Raw()) > 255 {
				t.Errorf("evidence pointer %q", e.Pointer.Raw())
			}
		}
	}
}

func TestMapCredsOfEditorMaps(t *testing.T) {
	secret := ph
	doc := `{"envs": {"API_KEY": "${file:/home/u/k}", "TOKEN": "${{ inputs.T }}", "PLAIN": "x", "WITH": "` + secret + `"},
	  "cert": {"cert": "/home/u/client.crt", "key": "${{ secrets.K }}", "passphrase": "` + secret + `", "empty": "", "n": 5}}`
	res := parse.Parse(parse.JSON, []byte(doc), parse.ConfigLimits(nil))
	if res.Tree == nil {
		t.Fatal(res.Refusal)
	}
	envs := mcpconf.MapCreds(ctx(t), res.Tree.Root.Get("envs"), "/envs", model.PlaceEnvLiteral, model.PlaceEnvReference)
	got := map[string]model.Place{}
	for _, cr := range envs {
		got[cr.KeyName.Raw()] = cr.Place
	}
	want := map[string]model.Place{"API_KEY": model.PlaceReference, "TOKEN": model.PlaceEnvReference, "WITH": model.PlaceEnvLiteral}
	if len(got) != len(want) || got["API_KEY"] != want["API_KEY"] || got["TOKEN"] != want["TOKEN"] || got["WITH"] != want["WITH"] {
		t.Errorf("envs: %v", got)
	}
	// Every member of a certificate map is a secret, whatever it is called.
	cert := mcpconf.SecretValueCreds(ctx(t), res.Tree.Root.Get("cert"), "/cert")
	got = map[string]model.Place{}
	for _, cr := range cert {
		got[cr.KeyName.Raw()] = cr.Place
	}
	want = map[string]model.Place{"cert": model.PlaceConfigLiteral, "key": model.PlaceEnvReference, "passphrase": model.PlaceConfigLiteral, "n": model.PlaceConfigLiteral}
	if len(got) != len(want) {
		t.Fatalf("cert: %v", got)
	}
	for k, p := range want {
		if got[k] != p {
			t.Errorf("cert %s: %s, want %s", k, got[k], p)
		}
	}
}

// FuzzReferences reads arbitrary text as a value: no panic, a file reference's
// path stays within its cap and is valid text, and a reference kind never
// comes with a literal verdict.
func FuzzReferences(f *testing.F) {
	for _, s := range []string{"${file:~/x}", "${{ inputs.X }}", "${env:A}", "${file:}", "${file:a}b}", "${file:" + strings.Repeat("é", 200) + "}", "Bearer ${file:/k}", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		kind := mcpconf.ReferenceKind(v)
		if path, _, ok := mcpconf.FileReference(v); ok {
			if len(path) > mcpconf.MaxRefPath || !utf8.ValidString(path) && utf8.ValidString(v) {
				t.Fatalf("path %q of %q", path, v)
			}
		}
		if got, _ := mcpconf.Classify("", v); kind != mcpconf.RefNone && got == mcpconf.Literal {
			t.Fatalf("%q is a reference and a literal", v)
		}
	})
}
