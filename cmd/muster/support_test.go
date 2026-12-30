package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	toml "github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/cloud"
	"github.com/Vasant18/muster/internal/export"
	"github.com/Vasant18/muster/internal/lowcode"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/msp"
	"github.com/Vasant18/muster/internal/network"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/saas"
	"github.com/Vasant18/muster/internal/seal"
	"github.com/Vasant18/muster/internal/sim"
	"github.com/Vasant18/muster/internal/tenant"
	"github.com/Vasant18/muster/internal/watch"
)

const supportPage = "../../docs/support.md"

var (
	schemaInText = regexp.MustCompile(`muster\\?\.([a-z][a-z-]*)/([0-9]+\.[0-9]+)`)
	schemaQuoted = regexp.MustCompile(`"muster\.([a-z][a-z-]*)/([0-9]+\.[0-9]+)\b`)
)

// supportRows reads the schema table of docs/support.md: kind to the version
// in the "Written now" column.
func supportRows(t *testing.T) map[string]string {
	t.Helper()
	rows := map[string]string{}
	for _, line := range strings.Split(string(read(t, supportPage)), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 4 || !strings.HasPrefix(strings.TrimSpace(cells[1]), "`muster.") {
			continue
		}
		kind := strings.TrimPrefix(strings.Trim(strings.TrimSpace(cells[1]), "`"), "muster.")
		if _, dup := rows[kind]; dup {
			t.Errorf("%s is listed twice", kind)
		}
		rows[kind] = strings.TrimSpace(cells[2])
	}
	if len(rows) == 0 {
		t.Fatal("docs/support.md has no schema table")
	}
	return rows
}

func kindAndVersion(t *testing.T, schema string) (string, string) {
	t.Helper()
	sc, err := model.ParseSchema(schema)
	if err != nil {
		t.Fatalf("%q: %v", schema, err)
	}
	return sc.Kind, strconv.Itoa(sc.Major) + "." + strconv.Itoa(sc.Minor)
}

// schemaFileKinds lists the kinds named in the JSON Schemas and the built-in
// data files, which must all be on the page.
func schemaFileKinds(t *testing.T) map[string]string {
	t.Helper()
	kinds := map[string]string{}
	files, err := filepath.Glob("../../docs/architecture/formats/*.schema.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no schema files: %v", err)
	}
	for _, f := range files {
		var doc any
		if err := json.Unmarshal(read(t, f), &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		var walk func(v any)
		walk = func(v any) {
			switch v := v.(type) {
			case string:
				if m := schemaInText.FindStringSubmatch(v); m != nil {
					kinds[m[1]] = f
				}
			case []any:
				for _, e := range v {
					walk(e)
				}
			case map[string]any:
				for _, e := range v {
					walk(e)
				}
			}
		}
		walk(doc)
	}
	return kinds
}

func dataFileVersions(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("../../internal/catalog/data/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no data files: %v", err)
	}
	out := map[string]string{}
	for _, f := range files {
		var head struct {
			Schema string `json:"schema"`
		}
		if err := json.Unmarshal(read(t, f), &head); err != nil || head.Schema == "" {
			continue
		}
		kind, version := kindAndVersion(t, head.Schema)
		out[kind] = version
	}
	return out
}

// codeVersions is what the code itself says each schema is: the constants the
// writers use, the built-in data files, and the schema strings written in the
// sources of the readers and writers that have no constant.
func codeVersions(t *testing.T) map[string]string {
	t.Helper()
	want := dataFileVersions(t)
	for _, s := range []string{bundle.Schema, census.Schema, report.Schema, tenant.TenantSchema, msp.Schema,
		export.SIEMSchema, sim.TruthSchema, saas.Schema, lowcode.Schema, network.Schema, cloud.Schema, watch.Schema, seal.Schema} {
		kind, version := kindAndVersion(t, s)
		want[kind] = version
	}
	literal := map[string]string{}
	for _, dir := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range schemaQuoted.FindAllStringSubmatch(string(src), -1) {
				if _, known := want[m[1]]; known {
					continue
				}
				if v, seen := literal[m[1]]; seen && v != m[2] {
					t.Errorf("%s: muster.%s is %s here and %s elsewhere", p, m[1], m[2], v)
				}
				literal[m[1]] = m[2]
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for kind, version := range literal {
		if _, known := want[kind]; !known {
			want[kind] = version
		}
	}
	return want
}

func TestSupportPageListsEverySchema(t *testing.T) {
	rows := supportRows(t)
	for kind, from := range schemaFileKinds(t) {
		if _, ok := rows[kind]; !ok {
			t.Errorf("docs/support.md does not list muster.%s (named in %s)", kind, from)
		}
	}
	for kind := range dataFileVersions(t) {
		if _, ok := rows[kind]; !ok {
			t.Errorf("docs/support.md does not list muster.%s (a built-in data file)", kind)
		}
	}
	for kind := range codeVersions(t) {
		if _, ok := rows[kind]; !ok {
			t.Errorf("docs/support.md does not list muster.%s (named in the code)", kind)
		}
	}
}

// The code reads these two tenant files by kind name and never writes them, so
// only formats.md gives their version.
var tenantFileWithoutWriter = map[string]bool{"weights": true, "registry-map": true}

func TestSupportPageVersionsMatchTheCode(t *testing.T) {
	rows := supportRows(t)
	code := codeVersions(t)
	formats := map[string]string{}
	for _, m := range schemaInText.FindAllStringSubmatch(string(read(t, "../../docs/architecture/formats.md")), -1) {
		formats[m[1]] = m[2]
	}
	for kind, version := range rows {
		if strings.HasPrefix(version, "not built") {
			if v, ok := code[kind]; ok {
				t.Errorf("muster.%s is marked not built, but the code writes or reads %s", kind, v)
			}
			continue
		}
		want, ok := code[kind]
		if !ok && tenantFileWithoutWriter[kind] {
			want, ok = formats[kind]
		}
		switch {
		case !ok:
			t.Errorf("muster.%s: nothing in the code to check %q against", kind, version)
		case version != want:
			t.Errorf("muster.%s: the page says %s, the code says %s", kind, version, want)
		}
	}
}

func TestSupportPageNotesNewerMinorVersionsAsTheCodeReadsThem(t *testing.T) {
	snap := mspCensus(mspTenant{slug: "acme", agents: 1})
	encoded, err := snap.Encode()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(encoded, &doc); err != nil {
		t.Fatal(err)
	}
	decode := func(change func(map[string]any)) error {
		var m map[string]any
		b, _ := json.Marshal(doc)
		json.Unmarshal(b, &m)
		change(m)
		b, _ = json.Marshal(m)
		_, err := census.Decode(b)
		return err
	}
	if err := decode(func(m map[string]any) { m["schema"] = "muster.snapshot/1.0" }); err != nil {
		t.Errorf("an older minor version: %v", err)
	}
	if err := decode(func(m map[string]any) { m["schema"] = "muster.snapshot/1.9"; m["later"] = 1 }); err != nil {
		t.Errorf("a newer minor version with a top-level field: %v", err)
	}
	err = decode(func(m map[string]any) {
		m["schema"] = "muster.snapshot/1.9"
		m["records"].([]any)[0].(map[string]any)["later"] = 1
	})
	if err == nil || errors.Is(err, model.ErrNewerSchema) {
		t.Errorf("a newer minor version with a record field was read, or called a newer major version: %v", err)
	}
	if err := decode(func(m map[string]any) { m["schema"] = "muster.snapshot/2.0" }); !errors.Is(err, model.ErrNewerSchema) {
		t.Errorf("a newer major version: %v", err)
	}

	ta := newTestApp(t)
	ta.initAcme(t)
	ta.mspTenantDo(t, "acme", func(tn tenantFiles) {
		cur, err := tn.ReadFile("tenant.toml", 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		later := strings.Replace(string(cur), tenant.TenantSchema, "muster.tenant/1.9", 1) + "later_key = 1\n"
		if err := tn.WriteFile("tenant.toml", []byte(later)); err != nil {
			t.Fatal(err)
		}
	})
	h, err := ta.home()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	tn, err := h.Open("acme")
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	if _, err := tn.Settings(toml.Unmarshal); err != nil {
		t.Errorf("tenant.toml of a newer minor version with an unknown key: %v", err)
	}
}
