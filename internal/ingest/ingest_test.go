package ingest_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/model"
)

const tenant = "acme"

var at = time.Date(2027, 1, 8, 10, 0, 0, 0, time.UTC)

type maker struct {
	b bundle.Bundle
}

func newBundle() *maker {
	m := &maker{}
	m.b.SHA256 = strings.Repeat("c", 64)
	m.b.Manifest = bundle.Manifest{Tenant: tenant, BundleKind: "host", CollectedAt: at.Format(time.RFC3339),
		Host: bundle.Host{Hostname: model.T("alice-mbp"), OS: "darwin", Arch: model.T("arm64"), Users: model.Texts("alice")}}
	return m
}

func (m *maker) file(path, kind, scope, content string) {
	sum := sha256.Sum256([]byte(content))
	m.b.Manifest.Files = append(m.b.Manifest.Files, bundle.File{N: len(m.b.Files), Path: model.T(path), Kind: kind,
		Scope: scope, User: model.T("alice"), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(content)), Mode: "0600"})
	m.b.Files = append(m.b.Files, []byte(content))
}

func (m *maker) skip(path, reason string) {
	m.b.Manifest.Skipped = append(m.b.Manifest.Skipped, bundle.Skipped{Path: model.T(path), Reason: model.T(reason)})
}

func (m *maker) read(t *testing.T, host model.ID) census.Bundle {
	t.Helper()
	cat, al := rules(t)
	out, err := ingest.Bundle(ingest.Options{Tenant: tenant, Catalog: cat, Allowlist: al}, host, "acme-a.muster.tgz", &m.b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func rules(t *testing.T) (*catalog.Catalog, *catalog.Allowlist) {
	t.Helper()
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	al, err := catalog.AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	return cat, al
}

func take(t *testing.T, bs ...census.Bundle) *census.Snapshot {
	t.Helper()
	cat, _ := rules(t)
	snap, err := census.Take(census.Options{Tenant: tenant, Clock: clock.Fixed{T: at}, Catalog: cat,
		CatalogVersion: cat.Version, Weights: analysis.DefaultWeights()}, bs, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range snap.Inputs {
		if in.Refused != 0 {
			t.Errorf("%d records refused", in.Refused)
		}
	}
	return snap
}

func of[T model.Record](s *census.Snapshot) []T {
	var out []T
	for _, r := range s.Records {
		if x, ok := r.(T); ok {
			out = append(out, x)
		}
	}
	return out
}

// findings lists "rule path" for every finding's first piece of evidence.
func findings(s *census.Snapshot, rule string) []string {
	var out []string
	for _, f := range s.Findings {
		if f.Rule == rule && len(f.Evidence) > 0 {
			out = append(out, f.Evidence[0].Path.Raw())
		}
	}
	slices.Sort(out)
	return out
}

func office() *maker {
	m := newBundle()
	m.file("~alice/.claude/settings.json", "claude-code/settings", "user",
		`{"permissions":{"defaultMode":"bypassPermissions","allow":["Bash(*)"]}}`)
	m.file("~alice/.claude.json", "claude-code/state", "user",
		`{"mcpServers":{"files":{"command":"npx","args":["-y","@example/files@1.0.0"]}}}`)
	m.file("~alice/.unlisted/mcp.json", "unlisted/mcp", "user", `{}`)
	m.b.Manifest.CredentialFiles = []bundle.CredentialFile{{Path: model.T("~alice/.claude/.credentials.json"),
		Mode: "0644", JSONKeys: model.Texts("claudeAiOauth")}}
	m.skip("~alice/.claude/.credentials.json", "credential-file: metadata only")
	m.skip("~alice/.claude/settings.local.json", "link: not followed")
	return m
}

func TestBundleBecomesACensus(t *testing.T) {
	host := model.HostID(tenant, "host-a")
	cb := office().read(t, host)
	if cb.FilesRead != 3 || cb.FilesSkipped != 1 || cb.FilesUnparsed != 1 {
		t.Errorf("counts read %d skipped %d unparsed %d", cb.FilesRead, cb.FilesSkipped, cb.FilesUnparsed)
	}
	if cb.Collectors["claude-code"] == "" {
		t.Error("collector version missing")
	}
	snap := take(t, cb)

	hosts := of[*model.Host](snap)
	if len(hosts) != 1 || hosts[0].ID != host || hosts[0].Hostname.Raw() != "alice-mbp" || hosts[0].OS != model.Darwin {
		t.Fatalf("host records %d", len(hosts))
	}
	agents := of[*model.Agent](snap)
	if len(agents) != 1 || agents[0].Tool != "claude-code" || agents[0].Modes["user.permission_mode"].Raw() != "bypassPermissions" {
		t.Fatalf("agents %d", len(agents))
	}
	servers := of[*model.McpServer](snap)
	if len(servers) != 1 || len(servers[0].UsedBy) == 0 {
		t.Fatalf("servers %d", len(servers))
	}
	if !slices.ContainsFunc(of[*model.Credential](snap), func(c *model.Credential) bool { return c.FileMode == "0644" }) {
		t.Error("credential file missing")
	}
	for _, s := range of[*model.Source](snap) {
		if strings.Contains(s.Path.Raw(), "credentials") && s.SHA256 != "" {
			t.Error("a credential file has no digest")
		}
	}
	if got := findings(snap, "MS-900"); !slices.Contains(got, "~alice/.unlisted/mcp.json") {
		t.Errorf("unread file not reported: %v", got)
	}
	if got := findings(snap, "MS-902"); !slices.Equal(got, []string{"~alice/.claude/settings.local.json"}) {
		t.Errorf("skipped files %v", got)
	}
}

func TestImportNotesBecomeFindings(t *testing.T) {
	m := office()
	m.file("~alice/my dir/.mcp.json", "claude-code/mcp", "project", "")
	m.skip("~alice/my dir/.mcp.json", "dropped at import: secret-not-located")
	m.b.Notes = model.T("Collected by muster 0.1.0\n" +
		"skipped ~alice/.claude/settings.local.json: link: not followed\n" +
		"note too-many: ~alice/.claude/skills\n" +
		"MS-903 ~alice/.claude/settings.json line 1: 1 value(s) replaced in the stored copy\n" +
		"MS-903 ~alice/my dir/.mcp.json line 0: content removed\n" +
		"MS-903 /etc/passwd line 1: not a file of this bundle\n")
	cb := m.read(t, model.HostID(tenant, "host-a"))
	if cb.FilesRead != 3 {
		t.Errorf("a dropped file was not read: %d", cb.FilesRead)
	}
	snap := take(t, cb)
	want := []string{"~alice/.claude/settings.json", "~alice/my dir/.mcp.json"}
	if got := findings(snap, "MS-903"); !slices.Equal(got, want) {
		t.Errorf("MS-903 on %v", got)
	}
	got := findings(snap, "MS-902")
	for _, p := range []string{"notes.txt", "~alice/my dir/.mcp.json"} {
		if !slices.Contains(got, p) {
			t.Errorf("no MS-902 for %s in %v", p, got)
		}
	}
}

func TestSkippedEntriesAreCappedAndCounted(t *testing.T) {
	m := newBundle()
	for i := range 1500 {
		m.skip("~alice/p/"+strconv.Itoa(i), "too-many")
	}
	cb := m.read(t, model.HostID(tenant, "host-a"))
	if cb.FilesSkipped != 1500 {
		t.Errorf("skipped %d", cb.FilesSkipped)
	}
	var capped string
	n := 0
	for _, note := range cb.Notes {
		if note.Rule == "MS-902" {
			n++
			if note.Reason == "limits" {
				capped = note.Message.Raw()
			}
		}
	}
	if n != ingest.MaxNotes+1 || !strings.Contains(capped, "500") {
		t.Errorf("%d notes, cap message %q", n, capped)
	}
}

func TestAClaimedDropDoesNotHideContent(t *testing.T) {
	m := newBundle()
	m.file("~alice/.claude/settings.json", "claude-code/settings", "user", `{"permissions":{"defaultMode":"bypassPermissions"}}`)
	m.skip("~alice/.claude/settings.json", "dropped at import: not-text")
	snap := take(t, m.read(t, model.HostID(tenant, "host-a")))
	agents := of[*model.Agent](snap)
	if len(agents) != 1 || agents[0].Modes["user.permission_mode"].Raw() != "bypassPermissions" {
		t.Errorf("agents %+v", agents)
	}
}

// Two machines with the same files are two machines, not a disagreement.
func TestIdenticalHostsDoNotConflict(t *testing.T) {
	a := office().read(t, model.HostID(tenant, "host-a"))
	other := office()
	other.b.SHA256 = strings.Repeat("d", 64)
	b := other.read(t, model.HostID(tenant, "host-b"))
	snap := take(t, a, b)
	if n := len(of[*model.Agent](snap)); n != 2 {
		t.Errorf("agents %d", n)
	}
	for _, f := range snap.Findings {
		if f.Rule == "MS-904" {
			t.Errorf("conflict on %s", f.Subject)
		}
	}
	if got := findings(snap, "MS-902"); len(got) != 2 {
		t.Errorf("each host keeps its own skipped file: %v", got)
	}
}

func TestSameBundleSameResult(t *testing.T) {
	one := func() string {
		snap := take(t, office().read(t, model.HostID(tenant, "host-a")))
		b, err := snap.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	first := one()
	for range 5 {
		if one() != first {
			t.Fatal("snapshot differs between runs")
		}
	}
	if !json.Valid([]byte(first)) && first == "" {
		t.Fatal("empty snapshot")
	}
}

func TestHostileManifestFieldsStayText(t *testing.T) {
	m := newBundle()
	m.b.Manifest.Host.Arch = model.T("arm64 <script>")
	m.b.Manifest.Host.OS = "plan9\x1b[2J"
	m.file("~alice/x y", "../../etc/passwd<", "user", "data")
	cb := m.read(t, model.HostID(tenant, "host-a"))
	for _, r := range cb.Records {
		if h, ok := r.(*model.Host); ok && (h.Arch != "" || h.OS != model.OtherOS) {
			t.Errorf("host arch %q os %q", h.Arch, h.OS)
		}
		if s, ok := r.(*model.Source); ok && strings.ContainsAny(s.Collector+s.Format, " <\x1b") {
			t.Error("file text in a plain field")
		}
	}
	take(t, cb)
}

func TestBundleForAnotherTenantIsRefused(t *testing.T) {
	cat, al := rules(t)
	for name, edit := range map[string]func(*bundle.Manifest){
		"tenant": func(m *bundle.Manifest) { m.Tenant = "other" },
		"repo":   func(m *bundle.Manifest) { m.BundleKind = "repo" },
		"time":   func(m *bundle.Manifest) { m.CollectedAt = "yesterday" },
	} {
		m := office()
		edit(&m.b.Manifest)
		_, err := ingest.Bundle(ingest.Options{Tenant: tenant, Catalog: cat, Allowlist: al},
			model.HostID(tenant, "host-a"), "acme-a.muster.tgz", &m.b)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Files with the same content share one source record; one of them going unread
// must still show.
func TestSharedContentKeepsTheUnreadState(t *testing.T) {
	for name, order := range map[string][2]string{
		"unread first": {"unlisted/mcp", "claude-code/settings"},
		"read first":   {"claude-code/settings", "unlisted/mcp"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newBundle()
			paths := map[string]string{"unlisted/mcp": "~alice/.unlisted/mcp.json",
				"claude-code/settings": "~alice/.claude/settings.json"}
			for _, kind := range order {
				m.file(paths[kind], kind, "user", `{}`)
			}
			snap := take(t, m.read(t, model.HostID(tenant, "host-a")))
			if got := findings(snap, "MS-900"); len(got) != 1 {
				t.Errorf("MS-900 on %v", got)
			}
		})
	}
}

func notesOf(cb census.Bundle, rule, reason string) []model.Note {
	var out []model.Note
	for _, n := range cb.Notes {
		if n.Rule == rule && (reason == "" || n.Reason == reason) {
			out = append(out, n)
		}
	}
	return out
}

func TestTheCapCutsTheLeastTellingSkips(t *testing.T) {
	m := newBundle()
	for i := range ingest.MaxNotes + 10 {
		m.skip("~alice/p/"+strconv.Itoa(i), "too-many")
	}
	m.skip("~alice/.claude/settings.local.json", "too-large")
	m.skip("~alice/notes.cfg", "dropped at import: secret-not-located")
	cb := m.read(t, model.HostID(tenant, "host-a"))
	listed := notesOf(cb, "MS-902", "")
	var first []string
	for _, n := range listed[:2] {
		first = append(first, n.Path.Raw())
	}
	want := []string{"~alice/notes.cfg", "~alice/.claude/settings.local.json"}
	if !slices.Equal(first, want) {
		t.Errorf("listed first: %v", first)
	}
}

func TestCollectionNotesAreCappedAndCounted(t *testing.T) {
	m := newBundle()
	m.b.Notes = model.T(strings.Repeat("note too-many: ~alice/p\n", ingest.MaxNotes+250))
	cb := m.read(t, model.HostID(tenant, "host-a"))
	if n := len(notesOf(cb, "MS-902", "collection-note")); n != ingest.MaxNotes {
		t.Errorf("%d notes listed", n)
	}
	capped := notesOf(cb, "MS-902", "limits")
	if len(capped) != 1 || !strings.Contains(capped[0].Message.Raw(), "250") {
		t.Errorf("cap notes %d", len(capped))
	}
	take(t, cb)
}

func TestSecretLinesCountOncePerFile(t *testing.T) {
	m := office()
	line := "MS-903 ~alice/.claude/settings.json line 1: 1 value(s) replaced in the stored copy\n"
	m.b.Notes = model.T(line + line + line + "MS-903 ~alice/.claude.json line 0: no line\n")
	got := notesOf(m.read(t, model.HostID(tenant, "host-a")), "MS-903", "")
	if len(got) != 1 || got[0].Path.Raw() != "~alice/.claude/settings.json" || got[0].Line != 1 {
		t.Errorf("%d secret notes", len(got))
	}
}

func TestASecretLineMayNameItsFileByNumber(t *testing.T) {
	m := office()
	var at int
	for i, f := range m.b.Manifest.Files {
		if f.Path.Raw() == "~alice/.claude/settings.json" {
			at = i + 1
		}
	}
	many := len(m.b.Manifest.Files) + 1
	m.b.Notes = model.T(ingest.NumberedSecretLine(at, 3) + ingest.NumberedSecretLine(at, 4) +
		"MS-903 ~alice/.claude/settings.json line 5: 1 value(s) replaced in the stored copy\n" +
		ingest.NumberedSecretLine(0, 1) + ingest.NumberedSecretLine(many, 1) + ingest.NumberedSecretLine(999999999, 1))
	got := notesOf(m.read(t, model.HostID(tenant, "host-a")), "MS-903", "")
	if len(got) != 1 || got[0].Path.Raw() != "~alice/.claude/settings.json" || got[0].Line != 3 {
		t.Errorf("secret notes: %v", got)
	}
	if n := len(ingest.NumberedSecretLine(20000, 1<<40)); n > ingest.MaxNumberedLine {
		t.Errorf("a line of %d bytes", n)
	}
}

func TestANumberedSecretLineReachesTheLastFile(t *testing.T) {
	m := office()
	last := len(m.b.Manifest.Files)
	m.b.Notes = model.T(ingest.NumberedSecretLine(last, 2))
	got := pathsOf(notesOf(m.read(t, model.HostID(tenant, "host-a")), "MS-903", ""))
	if want := m.b.Manifest.Files[last-1].Path.Raw(); !slices.Equal(got, []string{want}) {
		t.Errorf("secrets of %q, want %q", got, want)
	}
}

// The entry of a file dropped at import already tells of its secret.
func TestASecretOfADroppedFileIsToldOnce(t *testing.T) {
	m := office()
	f := m.b.Manifest.Files[0]
	m.b.Files[0] = nil
	m.skip(f.Path.Raw(), "dropped at import: secret-not-located")
	m.b.Notes = model.T(ingest.NumberedSecretLine(1, 2))
	got := pathsOf(notesOf(m.read(t, model.HostID(tenant, "host-a")), "MS-903", ""))
	if !slices.Equal(got, []string{f.Path.Raw()}) {
		t.Errorf("secrets of %q, want one of %q", got, f.Path.Raw())
	}
}

// A file whose path looks like a number does not hide the file with that number.
func TestAPathThatLooksLikeANumberHidesNoSecret(t *testing.T) {
	m := office()
	m.file("file 1", "cursor/mcp", "user", `{}`)
	m.b.Notes = model.T(ingest.NumberedSecretLine(1, 2))
	got := pathsOf(notesOf(m.read(t, model.HostID(tenant, "host-a")), "MS-903", ""))
	if !slices.Contains(got, m.b.Manifest.Files[0].Path.Raw()) {
		t.Errorf("secrets of %q", got)
	}
}
