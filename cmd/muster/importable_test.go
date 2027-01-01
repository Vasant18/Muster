package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/redact/scrub"
	"github.com/Vasant18/muster/internal/tenant"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

// importAndCensus takes the one bundle in a folder into the tenant and reads it back.
func importAndCensus(t *testing.T, ta *testApp, path string) string {
	t.Helper()
	ta.err.Reset()
	if c := ta.do("import", "--tenant", "acme", path); c != exitOK {
		t.Fatalf("import: exit %d: %s", c, tail(ta.err.String()))
	}
	said := ta.err.String()
	ta.err.Reset()
	if c := ta.do("census", "--tenant", "acme"); c != exitOK && c != exitFindings {
		t.Fatalf("census: exit %d: %s", c, tail(ta.err.String()))
	}
	return said
}

func tail(s string) string { return s[max(0, len(s)-400):] }

// sent writes a script bundle holding the files, each with a secret in it.
func sent(t *testing.T, ta *testApp, notes string, files int) string {
	t.Helper()
	h, _ := ta.home()
	tn, _ := h.Open("acme")
	key, _ := tn.Key()
	tn.Close()
	h.Close()
	m := bundle.Manifest{Tenant: "acme", BundleKind: "host", Collector: bundle.Collector{Kind: "script-sh", Version: model.T("1"), Catalog: model.T("1"), Redaction: model.T("textual/1")},
		CollectionKeyID: tenant.KeyID(key), CollectedAt: t0.Format(time.RFC3339),
		Host:   bundle.Host{Hostname: model.T("bob-laptop"), OS: "linux"},
		Limits: bundle.ManifestLimits{MaxFile: 1 << 20, MaxFiles: 100, MaxDepth: 4}}
	var contents [][]byte
	for i := range files {
		m.Files = append(m.Files, bundle.File{Path: model.T(fmt.Sprintf("~bob/p%02d/.cursor/mcp.json", i)), Kind: "cursor/mcp", Scope: "project", Mode: "0600"})
		contents = append(contents, []byte(`{"mcpServers": {"x": {"command": "x", "env": {"GITLAB_TOKEN": "`+tokens.Shapes["gitlab"].Good(i)+`"}}}}`))
	}
	var buf bytes.Buffer
	sum, err := bundle.Write(&buf, m, []byte(notes), contents)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := bundle.Name("acme", "bob-laptop", t0)
	if err := bundle.Save(dir, name, buf.Bytes(), sum); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

func storedNotes(t *testing.T, ta *testApp) string {
	t.Helper()
	paths := ta.storedBundles(t, "acme")
	if len(paths) != 1 {
		t.Fatalf("stored: %v", paths)
	}
	b, _, err := bundle.ReadFile(paths[0], bundle.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return b.Notes.Raw()
}

func TestImportMakesRoomInFullNotesForTheSecretsItFinds(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	limit := int(bundle.DefaultLimits().MaxMember)
	// The sender's notes fill the member: what a collector said is at the end.
	var notes strings.Builder
	for i := 0; notes.Len() < limit-500; i++ {
		fmt.Fprintf(&notes, "skipped ~bob/%d: too-large\n", i*7919)
	}
	notes.WriteString("note kept to the end " + strings.Repeat("z", 400) + "\n")
	importAndCensus(t, ta, sent(t, ta, notes.String(), 3))
	got := storedNotes(t, ta)
	if len(got) > limit || strings.Count(got, "\nMS-903 ") != 3 || !strings.Contains(got, "\nnote kept to the end ") ||
		!strings.Contains(got, "note too-many lines for notes.txt: ") {
		t.Errorf("%d bytes, %d secret lines: %s", len(got), strings.Count(got, "\nMS-903 "), tail(got))
	}
}

// Every file with a secret is a critical finding, however long the paths are.
func TestImportNamesEverySecretPastItsRoom(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	defer func(n int) { maxImportLines = n }(maxImportLines)
	maxImportLines = 600
	said := importAndCensus(t, ta, sent(t, ta, "Collected\n", 9))
	got := storedNotes(t, ta)
	if n := strings.Count(got, "\nMS-903 ~bob/"); n == 0 || n == 9 || n+strings.Count(got, "\nMS-903 file ") != 9 {
		t.Errorf("%d listed with a path: %s", n, got)
	}
	if strings.Count(said, "MS-903 critical") != 9 {
		t.Errorf("the run says of %d secrets", strings.Count(said, "MS-903 critical"))
	}
	snap, _ := latestSnapshot(t, ta)
	paths := map[string]bool{}
	for _, f := range snap.Findings {
		if f.Rule == "MS-903" && f.Severity == model.Critical && len(f.Evidence) > 0 {
			paths[f.Evidence[0].Path.Raw()] = true
		}
	}
	if len(paths) != 9 {
		t.Errorf("findings of %d files", len(paths))
	}
}

func TestTheRoomForSecretLinesTakesTheMostFilesOfABundle(t *testing.T) {
	long := strings.Repeat("d/", 2040)
	var found []secretAt
	for i := range bundle.DefaultLimits().MaxMembers {
		found = append(found, secretAt{i + 1, scrub.SecretNote(fmt.Sprintf("~bob/%s%d", long, i), 999999, 1)})
	}
	got := importedNotes("note kept\n", strings.Repeat("0", 64), found)
	if n := strings.Count(got, "\nMS-903 "); n != len(found) || len(got) > int(bundle.DefaultLimits().MaxMember) || !strings.Contains(got, "note kept\n") {
		t.Errorf("%d lines of %d, %d bytes", n, len(found), len(got))
	}
	if n := len(importedNotes("", "", found)); n > maxImportLines {
		t.Errorf("the lines have %d bytes of %d", n, maxImportLines)
	}
	// Paths of a usual length are all written out.
	found = found[:0]
	for i := range 5000 {
		found = append(found, secretAt{i + 1, scrub.SecretNote(fmt.Sprintf("~bob/%s%d", long[:600], i), 9, 1)})
	}
	if n := strings.Count(importedNotes("", "", found), "MS-903 ~bob/"); n != 5000 {
		t.Errorf("%d of 5000 with a path", n)
	}
}

// Every limit of a bundle holds at collection, so that import takes what was written.
func TestWhatACollectorWritesIsNeverOverALimitOfImport(t *testing.T) {
	for _, c := range []struct {
		name  string
		limit *int
		value int
		note  string
	}{
		{"file contents in all", &maxContentBytes, 300, "note the bundle holds at most 300 bytes of files; the rest were not read\n"},
		{"file entries in the manifest", &maxFileEntryBytes, 900, "note the bundle holds at most 900 bytes of file entries; the rest were not read\n"},
		{"skipped and link entries", &maxSkippedBytes, 300, "note too-many skipped paths to list: "},
		{"one file after redaction", &maxMemberBytes, 40, "skipped ~alice/.claude/settings.json: too-large\n"},
		{"one path", &maxShownPath, 20, "skipped ~alice/.claude/settings.json: path-too-long\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ta := newTestApp(t)
			ta.initAcme(t)
			home := filepath.Join(ta.dir, "home", "alice")
			write(t, filepath.Join(home, ".claude", "CLAUDE.md"), strings.Repeat("x", 250)+"\n")
			// 30 bytes as it is, and longer with the placeholder in it.
			write(t, filepath.Join(home, ".claude", "settings.json"), `{"env":{"A_TOKEN":"abcdefgh"}}`+"\n")
			for i := range 5 {
				write(t, filepath.Join(home, ".claude", "skills", fmt.Sprint(i), "SKILL.md"), strings.Repeat("y", 100)+"\n")
				dir := filepath.Join(home, ".claude", "agents")
				os.MkdirAll(dir, 0o700)
				os.Symlink("nowhere", filepath.Join(dir, fmt.Sprintf("l%d.md", i)))
			}
			defer func(n int) { *c.limit = n }(*c.limit)
			*c.limit = c.value
			out := filepath.Join(ta.dir, "out")
			if code := ta.do("collect", "--tenant", "acme", "--out", out, "--home", home); code != exitOK {
				t.Fatalf("collect: exit %d: %s", code, tail(ta.err.String()))
			}
			b, _, err := bundle.ReadFile(onlyBundle(t, out), bundle.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(b.Notes.Raw(), c.note) {
				t.Errorf("no %q\n%s", c.note, b.Notes.Raw())
			}
			importAndCensus(t, ta, onlyBundle(t, out))
		})
	}
}

func TestImportDropsAFileThatRedactionGrowsPastTheLimit(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	path := sent(t, ta, "Collected\n", 1)
	b, _, err := bundle.ReadFile(path, bundle.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	// Exactly the file as sent fits; the longer redacted one does not.
	defer func(n int) { maxMemberBytes = n }(maxMemberBytes)
	maxMemberBytes = len(b.Files[0])
	importAndCensus(t, ta, path)
	if n := storedNotes(t, ta); !strings.Contains(n, "\nMS-903 ") {
		t.Errorf("the secret is not said: %s", n)
	}
	stored, _, err := bundle.ReadFile(ta.storedBundles(t, "acme")[0], bundle.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.Files[0]) != 0 || len(stored.Manifest.Skipped) != 1 || stored.Manifest.Skipped[0].Reason.Raw() != "dropped at import: too-large" {
		t.Errorf("%d bytes kept, skipped %v", len(stored.Files[0]), stored.Manifest.Skipped)
	}
}
