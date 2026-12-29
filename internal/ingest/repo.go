package ingest

import (
	"fmt"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/repo"
)

// Repo reads a bundle written by the repository scan.
func Repo(opt Options, name string, b *bundle.Bundle) (census.Bundle, error) {
	m := b.Manifest
	if m.Tenant != opt.Tenant {
		return census.Bundle{}, fmt.Errorf("%w: collected for another tenant", ErrRefused)
	}
	if m.BundleKind != "repo" || m.Repo == nil || m.Repo.Name.Raw() == "" {
		return census.Bundle{}, fmt.Errorf("%w: not a repo bundle", ErrRefused)
	}
	at, err := time.Parse(time.RFC3339, m.CollectedAt)
	if err != nil {
		return census.Bundle{}, fmt.Errorf("%w: no collection time", ErrRefused)
	}
	repoName := m.Repo.Name.Raw()
	r := &reader{opt: opt, host: census.RepoScope(opt.Tenant, repoName), m: m, sources: map[string]model.ID{},
		out: census.Bundle{Name: name, SHA256: b.SHA256, Repo: repoName, CollectedAt: at,
			Collectors: map[string]string{repo.Collector: repo.Version}}}
	_, common := r.manifestEvidence("manifest")
	r.out.Records = append(r.out.Records, &model.Source{Common: common, Path: model.T("manifest.json"),
		Format: "json", Parse: model.ParseOK})

	files := make([]repo.File, len(m.Files))
	for i, f := range m.Files {
		files[i] = repo.File{Path: f.Path.Raw(), Data: b.Files[i]}
	}
	links := make([]repo.Link, len(m.Links))
	for i, l := range m.Links {
		links[i] = repo.Link{Path: l.Path.Raw(), Target: l.Target.Raw()}
	}
	scan := repo.Scan(repo.Input{Tenant: opt.Tenant, Repo: repoName, Files: files, Links: links, Catalog: opt.Catalog, Clock: opt.Clock})
	r.out.Records = append(r.out.Records, scan.Records...)
	r.out.Notes = scan.Notes
	r.out.FilesRead = len(files)
	for _, rec := range scan.Records {
		if s, ok := rec.(*model.Source); ok && s.SHA256 != "" { // a link is not a file
			switch s.Parse {
			case model.ParseRefused, model.ParseNotParsed, model.ParseTooLarge, model.ParseBinary:
				r.out.FilesUnparsed++
			}
		}
	}
	r.skipped()
	r.out.Authors = authors(m.Repo.Authors)
	return r.out, nil
}

// authors turns the manifest's per-file e-mails back into commits, one for
// each e-mail and file.
func authors(list []bundle.Author) []analysis.Commit {
	var out []analysis.Commit
	for _, a := range list {
		for i, e := range a.Emails {
			c := analysis.Commit{Email: e.Raw(), Files: []string{a.Path.Raw()}}
			if i < len(a.Commits) {
				c.Count = a.Commits[i]
			}
			out = append(out, c)
		}
	}
	return out
}
