package catalog

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestEditorToolsAreInTheCatalogue(t *testing.T) {
	c := mustBuiltin(t)
	for _, tc := range []struct {
		product, name string
		classes       []model.Class
		readOnly      bool
	}{
		{"windsurf", "Exec", []model.Class{model.ExecuteCode}, false},
		{"windsurf", "Read", []model.Class{model.ReadPrivateData}, true},
		{"windsurf", "Write", []model.Class{model.WriteData}, false},
		{"windsurf", "Fetch", []model.Class{model.IngestUntrusted, model.CommunicateOut}, false},
		{"windsurf", "BrowserTab", []model.Class{model.IngestUntrusted, model.CommunicateOut}, false},
		{"windsurf", "Computer", []model.Class{model.UnknownTools}, false},
		{"cline", "Read", []model.Class{model.ReadPrivateData}, true},
		{"cline", "Edit", []model.Class{model.WriteData}, false},
		{"cline", "Exec", []model.Class{model.ExecuteCode}, false},
		{"cline", "Browser", []model.Class{model.IngestUntrusted, model.CommunicateOut}, false},
		{"roo", "Read", []model.Class{model.ReadPrivateData}, true},
		{"roo", "Edit", []model.Class{model.WriteData}, false},
		{"roo", "Exec", []model.Class{model.ExecuteCode}, false},
		{"roo", "Browser", []model.Class{model.IngestUntrusted, model.CommunicateOut}, false},
		{"goose", "developer", []model.Class{model.ExecuteCode, model.WriteData}, false},
		{"goose", "computercontroller", []model.Class{model.IngestUntrusted, model.CommunicateOut}, false},
		{"goose", "memory", []model.Class{model.Persist}, false},
		{"zed", "terminal", []model.Class{model.ExecuteCode}, false},
		{"zed", "edit_file", []model.Class{model.WriteData}, false},
		{"zed", "write_file", []model.Class{model.WriteData}, false},
		{"zed", "delete_path", []model.Class{model.WriteData}, false},
		{"zed", "move_path", []model.Class{model.WriteData}, false},
		{"zed", "copy_path", []model.Class{model.WriteData}, false},
		{"zed", "create_directory", []model.Class{model.WriteData}, false},
		{"zed", "read_file", []model.Class{model.ReadPrivateData}, true},
		{"zed", "list_directory", []model.Class{model.ReadPrivateData}, true},
		{"zed", "grep", []model.Class{model.ReadPrivateData}, true},
		{"zed", "diagnostics", []model.Class{model.ReadPrivateData}, true},
		{"zed", "fetch", []model.Class{model.IngestUntrusted, model.CommunicateOut}, false},
		{"zed", "search_web", []model.Class{model.IngestUntrusted, model.CommunicateOut}, false},
		// the tool lists of these two are not in files: the tools are unknown
		{"continue", "built-in", []model.Class{model.UnknownTools}, false},
		{"jetbrains-ai", "built-in", []model.Class{model.UnknownTools}, false},
	} {
		tl, ok := c.Tool(tc.product, tc.name)
		if !ok {
			t.Errorf("%s/%s is not in the catalogue", tc.product, tc.name)
			continue
		}
		if !slices.Equal(tl.Classes, tc.classes) || tl.ReadOnly != tc.readOnly {
			t.Errorf("%s/%s: classes %v read-only %v", tc.product, tc.name, tl.Classes, tl.ReadOnly)
		}
	}
	// A read-only tool never carries a class that writes, runs or reaches out.
	for _, tl := range c.Tools {
		if !tl.ReadOnly {
			continue
		}
		for _, cl := range tl.Classes {
			if cl != model.ReadPrivateData {
				t.Errorf("%s/%s is read-only with class %s", tl.Tool, tl.Name, cl)
			}
		}
	}
}

func TestEditorRulesHaveStandardsFixesAndPlainText(t *testing.T) {
	c := mustBuiltin(t)
	for _, rule := range []string{"MS-025", "MS-064"} {
		if len(c.Labels(rule).All()) == 0 {
			t.Errorf("%s has no standards labels", rule)
		}
		if s, ok := FixText(rule); !ok || s == "" {
			t.Errorf("%s has no fix text", rule)
		}
		if s, ok := PlainMeaning(rule); !ok || s == "" {
			t.Errorf("%s has no plain meaning", rule)
		}
	}
	// MS-025 has the labels of MS-024 and MS-031; MS-064 those of the supply chain rules.
	for _, other := range []string{"MS-024", "MS-031"} {
		if !slices.Equal(c.Labels("MS-025").All(), c.Labels(other).All()) {
			t.Errorf("MS-025 labels %v differ from %s %v", c.Labels("MS-025").All(), other, c.Labels(other).All())
		}
	}
	if got := c.Labels("MS-064"); !slices.Equal(got.OWASPAgentic, []string{"ASI04"}) || !slices.Equal(got.MITREATLAS, []string{"AML.T0010"}) || len(got.OWASPMCP) != 0 {
		t.Errorf("MS-064 labels %+v", got)
	}
}

func TestGalleryHosts(t *testing.T) {
	c := mustBuiltin(t)
	for _, tc := range []struct {
		tool, host string
		want       bool
	}{
		{"vscode", "marketplace.visualstudio.com", true},
		{"vscode", "Marketplace.VisualStudio.com", true},
		{"vscode", "marketplace.visualstudio.com.", true},
		{"vscode", "marketplace.visualstudio.com:443", true},
		{"vscode", "ms-vscode.gallery.vsassets.io", true},
		{"vscode", "gallery.vsassets.io", false}, // the wildcard names subdomains only
		{"vscode", "evil-gallery.vsassets.io", false},
		{"vscode", "gallery.vsassets.io.evil.example", false},
		{"vscode", "evilmarketplace.visualstudio.com", false},
		{"vscode", "marketplace.visualstudio.com.evil.example", false},
		{"vscode", "extensions.example.test", false},
		{"vscode", "", false},
		{"vscode", "*", false},
		{"vscode", "*.gallery.vsassets.io", false},
		{"windsurf", "open-vsx.org", true},
		{"cursor", "open-vsx.org", true},
		{"vscode", "open-vsx.org", false}, // another product's default is not this product's
		{"unknown-tool", "marketplace.visualstudio.com", false},
	} {
		if got := c.GalleryHost(tc.tool, tc.host); got != tc.want {
			t.Errorf("GalleryHost(%q, %q) = %v", tc.tool, tc.host, got)
		}
	}
}

func TestInstructionReaders(t *testing.T) {
	c := mustBuiltin(t)
	for _, tc := range []struct {
		path string
		want []string
	}{
		{"~u/src/shop/AGENTS.md", []string{"cline", "goose", "jetbrains-ai", "roo", "windsurf", "zed"}},
		{"AGENTS.md", []string{"cline", "goose", "jetbrains-ai", "roo", "windsurf", "zed"}},
		{`~u\src\shop\agents.md`, []string{"cline", "goose", "jetbrains-ai", "roo", "windsurf", "zed"}},
		{"~u/src/shop/AGENT.md", []string{"roo", "windsurf", "zed"}},
		{"~u/src/shop/CLAUDE.md", []string{"jetbrains-ai", "windsurf", "zed"}},
		{"~u/src/shop/GEMINI.md", []string{"zed"}},
		{"~u/src/shop/.cursorrules", []string{"cline", "zed"}},
		{"~u/src/shop/.windsurfrules", []string{"cline", "windsurf", "zed"}},
		{"~u/src/shop/.clinerules", []string{"cline", "roo", "zed"}},
		{"~u/src/shop/.clinerules/style.md", []string{"cline", "roo", "zed"}}, // the folder form
		{"~u/src/shop/.github/copilot-instructions.md", []string{"zed"}},
		{"~u/src/shop/.rules", []string{"zed"}},
		{"~u/src/shop/.goosehints", []string{"goose"}},
		{"~u/src/shop/.agents/skills/lint/SKILL.md", []string{"cline", "goose", "windsurf", "zed"}},
		// look-alikes are not the file
		{"~u/src/shop/MYAGENTS.md", nil},
		{"~u/src/shop/AGENTS.md.bak", nil},
		{"~u/src/shop/docs/rules", nil},
		{"~u/src/shop/x.rules", nil},
		{"~u/src/shop/.clinerules-old/a.md", nil},
		{"~u/src/shop/not.agents/skills/x/SKILL.md", nil},
		{"", nil},
	} {
		got := c.ReadersOf(tc.path)
		if !slices.Equal(got, tc.want) {
			t.Errorf("ReadersOf(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestEditorDataIsChecked(t *testing.T) {
	good := `{"schema":"muster.catalog/1.0","version":"1","gallery_hosts":[{"tool":"t","hosts":["a.example","*.b.example"]}],"instruction_readers":[{"file":"X.md","tools":["a","b"]}]}`
	if _, err := Parse([]byte(good)); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"host with a scheme":     strings.Replace(good, `"a.example"`, `"https://a.example"`, 1),
		"host with a path":       strings.Replace(good, `"a.example"`, `"a.example/x"`, 1),
		"host with a port":       strings.Replace(good, `"a.example"`, `"a.example:443"`, 1),
		"host with capitals":     strings.Replace(good, `"a.example"`, `"A.example"`, 1),
		"bare wildcard":          strings.Replace(good, `"*.b.example"`, `"*"`, 1),
		"wildcard in the middle": strings.Replace(good, `"*.b.example"`, `"b.*.example"`, 1),
		"no hosts":               strings.Replace(good, `["a.example","*.b.example"]`, `[]`, 1),
		"empty tool":             strings.Replace(good, `"tool":"t"`, `"tool":""`, 1),
		"repeated tool":          strings.Replace(good, `]}],"instruction`, `]},{"tool":"t","hosts":["c.example"]}],"instruction`, 1),
		"reader file absolute":   strings.Replace(good, `"X.md"`, `"/X.md"`, 1),
		"reader file with dots":  strings.Replace(good, `"X.md"`, `"../X.md"`, 1),
		"reader file backslash":  strings.Replace(good, `"X.md"`, `"a\\X.md"`, 1),
		"reader file empty":      strings.Replace(good, `"X.md"`, `""`, 1),
		"no readers":             strings.Replace(good, `["a","b"]`, `[]`, 1),
		"repeated reader":        strings.Replace(good, `["a","b"]`, `["a","a"]`, 1),
		"repeated file":          strings.Replace(good, `]}]}`, `]},{"file":"x.md","tools":["a"]}]}`, 1),
	}
	for name, in := range bad {
		if in == good {
			t.Fatalf("%s: the test did not change the input", name)
		}
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzEditorLookups(f *testing.F) {
	for _, s := range []string{"AGENTS.md", ".agents/skills/x/SKILL.md", "marketplace.visualstudio.com:443", "*.x", "", "\\\\", "a//b", "\x00"} {
		f.Add(s)
	}
	cat, err := Builtin()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_ = cat.ReadersOf(s)
		for _, tool := range []string{"vscode", "windsurf", "zed", ""} {
			_ = cat.GalleryHost(tool, s)
		}
	})
}
