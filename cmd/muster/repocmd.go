package main

import (
	"bytes"
	"cmp"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/redact/scrub"
	"github.com/Vasant18/muster/internal/repo"
	"github.com/Vasant18/muster/internal/tenant"
	"github.com/Vasant18/muster/internal/walk"
)

const repoMaxDepth = 24

// maxCodeTries bounds the source files read to find the ones a scan can use.
var maxCodeTries = 4 * repo.MaxCodeFiles

// checkout is what was read of one repository, already redacted.
type checkout struct {
	files    []repo.File
	entries  []bundle.File // entries[i] describes files[i]
	links    []bundle.Link
	skipped  []bundle.Skipped
	listed   map[string]bool
	regular  map[string]bool // regular files the walk met; anything else skipped is a folder or odder
	capped   map[string]bool // code files past the count limit, which the scanner reports
	codeRead int             // code files the scan was given
	tried    int             // code files opened
	untried  int             // code files past the bound on those, and the first of them
	first    string
}

func (c *checkout) skip(p, why string) {
	if !c.listed[p] {
		c.listed[p] = true
		c.skipped = append(c.skipped, bundle.Skipped{Path: model.T(p), Reason: model.T(why)})
	}
}

func repoFormat(p string) string {
	base := path.Base(p)
	switch base {
	case "Pipfile", "poetry.lock", "uv.lock":
		return "toml"
	case "Pipfile.lock":
		return "json"
	}
	switch strings.ToLower(path.Ext(base)) {
	case ".json":
		return "json5"
	case ".yml", ".yaml":
		return "yaml"
	case ".toml":
		return "toml"
	case ".md", ".mdc":
		return "front-matter"
	case ".env":
		return "env"
	}
	return "text"
}

// readCheckout reads and redacts the files the scanner wants. Links are
// listed and never followed.
func (a *app) readCheckout(dir string, eng *redact.Engine, key redact.Key) (*checkout, error) {
	lim := walk.DefaultLimits()
	lim.MaxFile, lim.MaxDepth = repo.LockBytes, repoMaxDepth
	w, _, err := openOwned(dir, a.euid, lim)
	if err != nil {
		return nil, err
	}
	defer w.Close()
	c := &checkout{listed: map[string]bool{}, regular: map[string]bool{}, capped: map[string]bool{}}
	err = w.Walk(".", func(e walk.Entry) error {
		switch e.Type {
		case walk.TypeDir:
			if repo.Skipped(path.Base(e.Path)) {
				return walk.SkipDir
			}
		case walk.TypeLink:
			c.links = append(c.links, bundle.Link{Path: model.T(e.Path), Target: model.T(e.Target)})
		case walk.TypeRegular:
			c.regular[e.Path] = true
			a.readRepoFile(w, c, e, eng, key)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, n := range w.Notes() {
		c.skip(n.Path.Raw(), n.Reason)
	}
	if c.untried > 0 {
		c.skip(c.first, fmt.Sprintf("%s: %d source files were not tried", walk.ReasonTooMany, c.untried))
	}
	return c, nil
}

func (a *app) readRepoFile(w *walk.Walker, c *checkout, e walk.Entry, eng *redact.Engine, key redact.Key) {
	class := repo.Classify(e.Path)
	if class == repo.Skip {
		return
	}
	max := int64(class.Limit())
	if class == repo.Code {
		// One more than the scanner reads, so that it notes the limit.
		if c.codeRead > repo.MaxCodeFiles {
			c.capped[e.Path] = true
			c.skip(e.Path, "too-many")
			return
		}
		// A dropped file does not count toward that limit, so the tries are bounded too.
		if c.tried == maxCodeTries {
			if c.untried == 0 {
				c.first = e.Path
			}
			c.untried++
			return
		}
		c.tried++
		max = repo.LockBytes
	}
	if class == repo.Instructions {
		max = repo.LockBytes // a long file is cut, so that its start is still scanned
	}
	data, st, err := w.ReadFile(e.Path, max)
	if err != nil {
		c.skip(e.Path, reasonOf(err))
		return
	}
	out := scrub.File(eng, data, repoFormat(e.Path), key, parse.Limits{MaxBytes: repo.LockBytes, Clock: a.clock})
	if out.Drop != "" {
		c.skip(e.Path, out.Drop)
		return
	}
	text, cut := out.Text, false
	if class == repo.Code && len(text) > repo.CodeBytes {
		text, cut = cutAtLine(text, repo.CodeBytes), true
	}
	if class == repo.Instructions && len(text) > repo.CodeBytes {
		text, cut = text[:repo.CodeBytes], true // not at a line: one long line must not empty the file
	}
	size := st.Size
	if class == repo.Code {
		c.codeRead++
	}
	c.files = append(c.files, repo.File{Path: e.Path, Data: bytes.Clone(text)})
	c.entries = append(c.entries, bundle.File{
		Path: model.T(e.Path), Kind: "repo/" + repoKind[class], Scope: "repo", OrigSize: &size, Mode: "0644",
		MTime:      st.MTime.UTC().Truncate(time.Second).Format(time.RFC3339),
		Redactions: &bundle.Redactions{Textual: out.Textual, Structural: out.Structural}, Truncated: cut,
	})
}

var repoKind = map[repo.Class]string{repo.Workflow: "workflow", repo.Action: "action", repo.Manifest: "manifest",
	repo.Lock: "lock", repo.Dockerfile: "dockerfile", repo.Config: "config", repo.Code: "code",
	repo.Instructions: "instructions"}

// manifestAuthors lists who committed to the files that are in the bundle.
func manifestAuthors(commits []analysis.Commit, files []bundle.File) []bundle.Author {
	emails := map[string]map[string]int{}
	for _, f := range files {
		emails[f.Path.Raw()] = map[string]int{}
	}
	for _, c := range commits {
		for _, p := range slices.Compact(slices.Sorted(slices.Values(c.Files))) {
			if m, ok := emails[p]; ok {
				m[c.Email]++
			}
		}
	}
	var out []bundle.Author
	for _, p := range slices.Sorted(maps.Keys(emails)) {
		if len(emails[p]) == 0 {
			continue
		}
		au := bundle.Author{Path: model.T(p)}
		for _, e := range slices.Sorted(maps.Keys(emails[p])) {
			au.Emails = append(au.Emails, model.T(e))
			au.Commits = append(au.Commits, emails[p][e])
		}
		out = append(out, au)
	}
	return out
}

// writeRepoBundle stores the redacted files in the tenant. A file a bundle
// cannot hold was scanned and is listed as skipped.
func (a *app) writeRepoBundle(t *tenant.Tenant, m bundle.Manifest, c *checkout, commits []analysis.Commit,
	at time.Time) (string, string, error) {
	lim := bundle.DefaultLimits()
	var (
		files [][]byte
		total = int64(lim.MaxManifest)
	)
	m.Links, m.Skipped = c.links, slices.Clone(c.skipped)
	for i, f := range c.files {
		n := int64(len(f.Data))
		if n > lim.MaxMember || total+n > lim.MaxTotal || len(files) >= lim.MaxMembers-2 {
			m.Skipped = append(m.Skipped, bundle.Skipped{Path: c.entries[i].Path, Reason: model.T("too-large-for-bundle")})
			continue
		}
		total += n
		files = append(files, f.Data)
		m.Files = append(m.Files, c.entries[i])
	}
	m.Repo.Authors = manifestAuthors(commits, m.Files)

	var buf bytes.Buffer
	sum, err := bundle.WriteReadable(&buf, m, nil, files)
	if err != nil {
		return "", "", err
	}
	root, err := t.Sub("repos")
	if err != nil {
		return "", "", err
	}
	root.Close()
	name := bundle.Name(t.Slug, m.Repo.Name.Raw(), at)
	if err := t.WriteFile("repos/"+name, buf.Bytes()); err != nil {
		return "", "", err
	}
	return name, sum, t.WriteFile("repos/"+name+".sha256", bundle.Sidecar(sum, name))
}

func readAuthors(p string) ([]analysis.Commit, []model.Note, error) {
	data, err := readAll(p)
	if err != nil {
		return nil, nil, err
	}
	if len(data) > repo.AuthorsBytes {
		return nil, nil, refuse("too-large")
	}
	commits, notes := repo.ParseAuthors(data)
	return commits, notes, nil
}

func (a *app) repoCmd(args []string) int {
	flags := flag.NewFlagSet("repo", flag.ContinueOnError)
	slug := flags.String("tenant", "", "")
	authors := flags.String("authors", "", "")
	var failOn threshold
	flags.Var(&failOn, "fail-on", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) != 1 {
		return a.usage("repo")
	}
	h, err := a.home()
	if err != nil {
		return a.fail("MUSTER_HOME", err)
	}
	defer h.Close()
	t, code := a.openTenant(h, *slug)
	if code != exitOK {
		return code
	}
	defer t.Close()
	return a.scanRepo(t, rest[0], *authors, failOn)
}

// repoScan is one checkout, read, redacted and analysed.
type repoScan struct {
	name     string
	at       time.Time
	checkout *checkout
	commits  []analysis.Commit
	records  []model.Record // as the collectors and the scanner found them
	result   analysis.Result
	manifest bundle.Manifest // without the files
}

// scanRepo scans the checkout at dir for the tenant and prints what it found.
func (a *app) scanRepo(t *tenant.Tenant, dir, authorsPath string, failOn threshold) int {
	s, code := a.analyseRepo(t, dir, authorsPath)
	if s == nil {
		return code
	}
	bundleName, sum, err := a.writeRepoBundle(t, s.manifest, s.checkout, s.commits, s.at)
	if err != nil {
		var re *bundle.RefusedError
		if errors.As(err, &re) {
			return a.fail(dir, err)
		}
		return a.internal(err)
	}
	home, err := a.homeDir()
	if err != nil {
		return a.fail("MUSTER_HOME", err)
	}

	fmt.Fprintf(a.stdout, "repo %s: %d file(s) read, %d agent(s), %d finding(s)\n",
		term(s.name), len(s.checkout.files), len(s.result.Agents), len(s.result.Findings))
	a.printFindings(s.result.Findings)
	fmt.Fprintf(a.stdout, "bundle %s\nsha256 %s\n",
		term(filepath.Join(home, "tenants", t.Slug, "repos", bundleName)), sum)
	return failOn.code(s.result.Findings)
}

// analyseRepo returns nil and the exit code when the checkout cannot be read.
func (a *app) analyseRepo(t *tenant.Tenant, dir, authorsPath string) (*repoScan, int) {
	set, err := t.Settings(toml.Unmarshal)
	if err != nil {
		return nil, a.unreadable("tenant.toml", err)
	}
	accepted, err := readAccepted(t)
	if err != nil {
		return nil, a.unreadable(acceptedFile, err)
	}
	inputs, code := a.censusInputs(t)
	if code != exitOK {
		return nil, code
	}
	cat, err := catalog.Builtin()
	if err != nil {
		return nil, a.internal(err)
	}
	red, err := catalog.RedactionRules()
	if err != nil {
		return nil, a.internal(err)
	}
	eng, err := redact.Default()
	if err != nil {
		return nil, a.internal(err)
	}
	raw, err := t.Key()
	if err != nil {
		return nil, a.unreadable("keys/collection.key", err)
	}
	keyID := tenant.KeyID(raw)
	key, err := redact.NewKey(raw)
	clear(raw)
	if err != nil {
		return nil, a.unreadable("keys/collection.key", err)
	}

	var commits []analysis.Commit
	var notes []model.Note
	if authorsPath != "" {
		if commits, notes, err = readAuthors(authorsPath); err != nil {
			return nil, a.fail(authorsPath, err)
		}
		for _, n := range notes {
			a.say("%s: %s", term(filepath.Base(authorsPath)), term(n.Message.Raw()))
		}
	}

	abs, err := filepath.Abs(dir)
	if err == nil {
		var fi os.FileInfo
		if fi, err = os.Lstat(abs); err == nil && !fi.IsDir() {
			err = refuse("not-a-directory")
		}
	}
	if err != nil {
		return nil, a.fail(dir, err)
	}
	c, err := a.readCheckout(abs, eng, key)
	if err != nil {
		return nil, a.fail(dir, err)
	}
	for _, s := range c.skipped {
		a.say("skipped %s: %s", term(s.Path.Raw()), term(s.Reason.Raw()))
	}

	name := filepath.Base(abs)
	now := a.clock.Now().UTC().Truncate(time.Second)
	var links []repo.Link
	for _, l := range c.links {
		links = append(links, repo.Link{Path: l.Path.Raw(), Target: l.Target.Raw()})
	}
	scan := repo.Scan(repo.Input{Tenant: t.Slug, Repo: name, Files: c.files, Links: links, Catalog: cat, Clock: a.clock})
	unread(t.Slug, name, c, &scan)
	res, notices := census.Analyse(analysis.Input{Records: scan.Records, Notes: scan.Notes, Catalog: cat,
		Weights: inputs.weights, Owners: inputs.owners, Authors: commits,
		SkillSourcesAllowed: set.SkillSourcesAllowed, Now: now}, accepted, set.AcceptMaxDays)
	for _, n := range notices {
		if n.Reason != census.NoticeAcceptStale {
			a.say("%s entry %d: %s", acceptedFile, n.Entry, term(n.Message))
		}
	}

	return &repoScan{name: name, at: now, checkout: c, commits: commits, records: scan.Records, result: res,
		manifest: bundle.Manifest{
			Tenant: t.Slug, BundleKind: "repo",
			Collector: bundle.Collector{Kind: "binary", Version: model.T(version), Catalog: model.T(cat.Version),
				Redaction: model.T("textual+structural/" + red.Version)},
			CollectionKeyID: keyID, CollectedAt: now.Format(time.RFC3339),
			Host:   bundle.Host{OS: manifestOS(a.goos), Arch: model.T(a.goarch)},
			Repo:   &bundle.Repo{Name: model.T(name)},
			Limits: bundle.ManifestLimits{MaxFile: repo.LockBytes, MaxFiles: repo.MaxCodeFiles, MaxDepth: repoMaxDepth},
		}}, exitOK
}

// The reasons that are said for any file, not only one that steers an agent.
var walkLimits = map[string]bool{walk.ReasonTooDeep: true, walk.ReasonPathTooLong: true,
	walk.ReasonUnreadable: true, walk.ReasonChanged: true, walk.ReasonBadPath: true}

// unread adds what a scan did not read; an import reports the same from the
// bundle's manifest, under the same subjects.
func unread(tenantSlug, name string, c *checkout, scan *repo.Result) {
	scope := census.RepoScope(tenantSlug, name)
	for _, s := range c.skipped {
		p, why := s.Path.Raw(), s.Reason.Raw()
		limit := walkLimits[why] || strings.HasPrefix(why, walk.ReasonTooMany) // a count may follow
		if c.capped[p] || c.regular[p] && !limit && !repo.Steers(p) {
			continue
		}
		src := ingest.SkippedSource(tenantSlug, scope, p)
		src.Collector, src.CollectorVersion = repo.Collector, repo.Version
		scan.Records = append(scan.Records, src)
		scan.Notes = append(scan.Notes, model.Note{Rule: "MS-902", Reason: "file-not-collected", Source: src.ID, Path: s.Path, Message: s.Reason})
	}
}

// printFindings lists findings, the most severe first, each with the subject
// that muster accept takes.
func (a *app) printFindings(findings []model.Finding) {
	findings = slices.Clone(findings)
	at := func(f model.Finding) string {
		if len(f.Evidence) == 0 {
			return "-"
		}
		e := f.Evidence[0]
		if e.Line == 0 {
			return e.Path.Raw()
		}
		return fmt.Sprintf("%s:%d", e.Path.Raw(), e.Line)
	}
	slices.SortStableFunc(findings, func(x, y model.Finding) int {
		return cmp.Or(cmp.Compare(y.Severity, x.Severity), cmp.Compare(x.Rule, y.Rule),
			cmp.Compare(at(x), at(y)), cmp.Compare(x.Subject, y.Subject))
	})
	for _, f := range findings {
		state := ""
		if f.State == model.StateAccepted {
			state = " (accepted)"
		}
		fmt.Fprintf(a.stdout, "%-8s %s %s  %s\n         subject %s%s\n", f.Severity.Name(), term(f.Rule), term(at(f)),
			term(f.Explanation.Raw()), term(string(f.Subject)), state)
	}
}
