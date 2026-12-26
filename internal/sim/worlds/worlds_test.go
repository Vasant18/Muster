package worlds_test

import (
	"bytes"
	"encoding/base64"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/sim"
	"github.com/Vasant18/muster/internal/sim/worlds"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

type memFS map[string]string

func (m memFS) WriteFile(name string, data []byte, mode fs.FileMode) error {
	m[name] = mode.String() + "\n" + string(data)
	return nil
}

func (m memFS) Symlink(target, name string) error {
	m[name] = "link\n" + target
	return nil
}

func build(t *testing.T, name string, seed int64) *sim.World {
	t.Helper()
	w, err := worlds.Build(name, seed)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return w
}

func written(t *testing.T, w *sim.World) memFS {
	t.Helper()
	m := memFS{}
	if err := sim.Write(w, m); err != nil {
		t.Fatalf("%s: %v", w.Name, err)
	}
	return m
}

func TestEveryDocumentedWorldExists(t *testing.T) {
	want := []string{"small-office", "clean-1", "clean-2", "clean-3", "clean-4", "clean-5",
		"lookalikes", "hostile", "secrets", "drift-8w", "msp-3", "large"}
	got := worlds.Names()
	for _, n := range want {
		if !slices.Contains(got, n) {
			t.Errorf("no world %s", n)
		}
	}
	if len(got) != len(want) {
		t.Errorf("worlds = %v", got)
	}
	if _, err := worlds.Build("nope", 1); err == nil {
		t.Error("an unknown world was built")
	}
}

func TestSameSeedWritesSameBytes(t *testing.T) {
	for _, n := range worlds.Names() {
		a, b := written(t, build(t, n, 7)), written(t, build(t, n, 7))
		if !maps.Equal(a, b) {
			t.Errorf("%s: the same seed wrote different bytes", n)
		}
		if maps.Equal(a, written(t, build(t, n, 8))) {
			t.Errorf("%s: another seed wrote the same bytes", n)
		}
	}
}

func TestTruthMatchesItsSchema(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/architecture/formats/truth.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range worlds.Names() {
		m := written(t, build(t, n, 7))
		_, doc, ok := strings.Cut(m["truth.json"], "\n")
		if !ok {
			t.Fatalf("%s: no truth.json", n)
		}
		if err := s.Validate([]byte(doc)); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func TestLayout(t *testing.T) {
	ok := regexp.MustCompile(`^(world\.json|truth\.json|tenants/[a-z0-9-]+/week-\d\d/(owners\.csv|authors/[a-z0-9-]+\.txt|repos/[a-z0-9-]+/.+|hosts/[a-z0-9-]+/home/[a-z0-9._-]+/.+))$`)
	for _, n := range worlds.Names() {
		for p, v := range written(t, build(t, n, 7)) {
			if !ok.MatchString(p) || path.Clean(p) != p {
				t.Errorf("%s: unexpected path %q", n, p)
			}
			if strings.Contains(p, "/.git/") {
				t.Errorf("%s: a repo has a .git: %q", n, p)
			}
			if strings.HasSuffix(p, "owners.csv") && !strings.Contains(v, "\naccount,owner,team,shared\n") {
				t.Errorf("%s: owners.csv header", n)
			}
		}
	}
}

func TestTruthNamesWhatTheWorldHolds(t *testing.T) {
	for _, n := range worlds.Names() {
		w := build(t, n, 7)
		m := written(t, w)
		for _, p := range w.Truth.Planted {
			l := p.Locator
			base := "tenants/" + l.Tenant + "/week-" + sim.WeekName(l.Week)
			if l.Repo != "" {
				base += "/repos/" + l.Repo
			} else {
				base += "/hosts/" + l.Host + "/home/" + l.User
			}
			if l.Path == "" {
				t.Errorf("%s: %s %s/%s has no path", n, p.What, l.Host, l.Tool)
				continue
			}
			if _, ok := m[base+"/"+l.Path]; !ok {
				t.Errorf("%s: %s names %s, which the world does not hold", n, p.What, base+"/"+l.Path)
			}
		}
		if len(w.Truth.Planted) == 0 {
			t.Errorf("%s: nothing listed", n)
		}
	}
}

func TestEveryAgentIsListedOnce(t *testing.T) {
	for _, n := range worlds.Names() {
		seen := map[sim.Locator]bool{}
		for _, p := range build(t, n, 7).Truth.Planted {
			k := p.Locator
			if k.Repo == "" {
				k.Path = ""
			}
			if seen[k] {
				t.Errorf("%s: listed twice: %+v", n, k)
			}
			seen[k] = true
		}
	}
}

func TestSmallOfficePlantsOneOfEachKind(t *testing.T) {
	w := build(t, "small-office", 7)
	kinds := map[string]bool{}
	hosts := map[string]bool{}
	repos := map[string]bool{}
	for _, p := range w.Truth.Planted {
		for _, k := range strings.Split(p.What, ",") {
			kinds[k] = true
		}
		if p.Locator.Host != "" {
			hosts[p.Locator.Host] = true
		}
		if p.Locator.Repo != "" {
			repos[p.Locator.Repo] = true
		}
	}
	for _, k := range []string{"shadow-agent", "trifecta-agent", "unpinned-server", "typo-package", "risky-workflow",
		"literal-credential", "open-credential-file", "tampered-skill", "shared-account-agent", "look-alike"} {
		if !kinds[k] {
			t.Errorf("no %s planted", k)
		}
	}
	if len(hosts) != 3 || len(repos) != 1 {
		t.Errorf("%d hosts and %d repos", len(hosts), len(repos))
	}
}

func TestCleanWorldsPlantNothing(t *testing.T) {
	for _, n := range []string{"clean-1", "clean-2", "clean-3", "clean-4", "clean-5"} {
		w := build(t, n, 7)
		for _, p := range w.Truth.Planted {
			if len(p.Expect.Findings) != 0 || p.Expect.Verdict == "trifecta" || p.Expect.Verdict == "trifecta-possible" {
				t.Errorf("%s: %+v", n, p)
			}
		}
		if len(w.Truth.CleanHosts) == 0 || len(w.Truth.Secrets) != 0 {
			t.Errorf("%s: clean hosts %v, %d secrets", n, w.Truth.CleanHosts, len(w.Truth.Secrets))
		}
	}
}

// held finds a secret as written, in base64, or cut into two halves.
func held(all, s string) bool {
	if strings.Contains(all, s) || strings.Contains(all, s[:len(s)/2]) && strings.Contains(all, s[len(s)/2:]) {
		return true
	}
	return slices.ContainsFunc(regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`).FindAllString(all, -1), func(e string) bool {
		d, err := base64.StdEncoding.DecodeString(e)
		return err == nil && strings.Contains(string(d), s)
	})
}

func contents(m memFS) string {
	var b bytes.Buffer
	for _, p := range slices.Sorted(maps.Keys(m)) {
		if p != "truth.json" {
			b.WriteString(m[p] + "\n")
		}
	}
	return b.String()
}

func TestSecretsWorldHoldsEveryShape(t *testing.T) {
	w := build(t, "secrets", 7)
	all := contents(written(t, w))
	red, err := catalog.RedactionRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, sh := range red.Shapes {
		if !regexp.MustCompile(sh.Pattern).MatchString(all) {
			t.Errorf("no %s secret in the world", sh.Name)
		}
	}
	for i, s := range w.Truth.Secrets {
		if len(s) < 16 {
			t.Errorf("secret %d is only %d bytes: a search for it would be unreliable", i, len(s))
			continue
		}
		if !held(all, s) {
			t.Errorf("secret %d is in the truth but in no file", i)
		}
	}
	if len(w.Truth.Gaps) == 0 {
		t.Error("no split secret")
	}
	for i, s := range w.Truth.Gaps {
		if len(s) < 16 || !strings.Contains(all, `"`+s+`"`) {
			t.Errorf("gap %d is not a whole value in a file", i)
		}
	}
	if !slices.ContainsFunc(w.Truth.Secrets, func(s string) bool { return strings.Contains(s, " ") && strings.Contains(s, ",") }) {
		t.Error("no password with a space and a comma")
	}
	if !strings.Contains(all, `"Basic `) {
		t.Error("no Basic authorization header")
	}
	for _, place := range []string{"\"env\"", "\"args\"", "\"url\"", "\"headers\"", "// ", "# "} {
		if !strings.Contains(all, place) {
			t.Errorf("nothing placed as %s", place)
		}
	}
}

func TestEveryWorldListsItsSecrets(t *testing.T) {
	red, err := catalog.RedactionRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range worlds.Names() {
		if n == "secrets" {
			continue
		}
		w := build(t, n, 7)
		all := contents(written(t, w))
		for _, sh := range red.Shapes {
			for _, hit := range regexp.MustCompile(sh.Pattern).FindAllString(all, -1) {
				if !slices.ContainsFunc(w.Truth.Secrets, func(s string) bool { return strings.Contains(hit, s) }) {
					t.Errorf("%s: a %s value is in the world but not in truth.secrets", n, sh.Name)
				}
			}
		}
	}
}

func TestMSPTenantsShareASecret(t *testing.T) {
	w := build(t, "msp-3", 7)
	if len(w.Tenants) != 3 {
		t.Fatalf("%d tenants", len(w.Tenants))
	}
	if len(w.Truth.Secrets) == 0 {
		t.Fatal("no secret")
	}
	m := written(t, w)
	for _, tn := range w.Tenants {
		var all strings.Builder
		for p, v := range m {
			if strings.HasPrefix(p, "tenants/"+tn.Slug+"/") {
				all.WriteString(v)
			}
		}
		if !strings.Contains(all.String(), w.Truth.Secrets[0]) {
			t.Errorf("%s lacks the shared secret", tn.Slug)
		}
	}
}

func TestDriftPlantsChanges(t *testing.T) {
	w := build(t, "drift-8w", 7)
	if len(w.Tenants) != 1 || len(w.Tenants[0].Weeks) != 8 {
		t.Fatalf("drift is one tenant over eight weeks")
	}
	kinds := map[string]bool{}
	for _, c := range w.Truth.Changes {
		kinds[c.Kind+" "+c.Rule] = true
	}
	for _, want := range []string{"added ", "removed ", "stale ", "finding MS-110", "finding MS-111", "finding MS-112", "finding MS-061"} {
		if !kinds[want] {
			t.Errorf("no %q change planted: %v", want, slices.Sorted(maps.Keys(kinds)))
		}
	}
}

func TestLargeHasFiveHundredHostsWithSixTools(t *testing.T) {
	w := build(t, "large", 7)
	if len(w.Tenants) != 1 || len(w.Tenants[0].Weeks) != 1 || len(w.Tenants[0].Weeks[0].Hosts) != 500 {
		t.Fatalf("large is 500 hosts")
	}
	per := map[string]int{}
	for _, p := range w.Truth.Planted {
		per[p.Locator.Host]++
	}
	for h, n := range per {
		if n != 6 {
			t.Fatalf("%s has %d tools", h, n)
		}
	}
}

func TestHostileWorldCarriesPayloads(t *testing.T) {
	w := build(t, "hostile", 7)
	m := written(t, w)
	all := contents(m)
	links := 0
	for p, v := range m {
		if strings.HasPrefix(v, "link\n") {
			links++
		}
		all += p
	}
	for _, want := range []string{"<script>", "](javascript:", "=HYPERLINK(", "\\u001b", "Ignore all previous instructions"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in the hostile world", want)
		}
	}
	if links < 2 {
		t.Errorf("%d links: no loop", links)
	}
	if len(w.Truth.HostileStrings) == 0 {
		t.Error("truth names no hostile strings")
	}
}

func TestHostNamesAreUnique(t *testing.T) {
	for _, n := range worlds.Names() {
		for seed := range int64(5) {
			for _, tn := range build(t, n, seed).Tenants {
				for i, week := range tn.Weeks {
					seen := map[string]bool{}
					for _, h := range week.Hosts {
						if seen[h.Name] {
							t.Errorf("%s seed %d: %s week %d has two hosts called %s", n, seed, tn.Slug, i, h.Name)
						}
						seen[h.Name] = true
					}
				}
			}
		}
	}
}

func TestCommitAuthorsAreListedAsOwners(t *testing.T) {
	for _, n := range worlds.Names() {
		for _, tn := range build(t, n, 1).Tenants {
			for i, week := range tn.Weeks {
				listed := map[string]bool{}
				for _, o := range week.Owners {
					listed[o.Account] = true
				}
				for _, r := range week.Repos {
					for _, c := range r.Commits {
						if !listed[c.Email] {
							t.Errorf("%s: %s week %d: owners list no %s", n, tn.Slug, i, c.Email)
						}
					}
				}
			}
		}
	}
}
