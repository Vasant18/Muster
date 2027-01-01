// Package ingest turns a stored bundle into the records and notes a census
// takes: it runs the collectors over the bundle's files and reports what the
// bundle says was left out. It opens nothing.
package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/claudecode"
	"github.com/Vasant18/muster/internal/collect/claudedesktop"
	"github.com/Vasant18/muster/internal/collect/cline"
	"github.com/Vasant18/muster/internal/collect/codex"
	"github.com/Vasant18/muster/internal/collect/continuedev"
	"github.com/Vasant18/muster/internal/collect/cursor"
	"github.com/Vasant18/muster/internal/collect/gemini"
	"github.com/Vasant18/muster/internal/collect/goose"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/collect/jetbrains"
	"github.com/Vasant18/muster/internal/collect/openclaw"
	"github.com/Vasant18/muster/internal/collect/services"
	"github.com/Vasant18/muster/internal/collect/vscode"
	"github.com/Vasant18/muster/internal/collect/windsurf"
	"github.com/Vasant18/muster/internal/collect/zed"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/procs"
	"github.com/Vasant18/muster/internal/redact/scrub"
	"github.com/Vasant18/muster/internal/repo"
)

// MaxNotes is the most skipped entries, and the most collection notes, one
// bundle lists; the rest are counted.
const MaxNotes = 1000

// ErrRefused is wrapped by every reason a bundle cannot be read into a census.
var ErrRefused = errors.New("ingest: refused")

// Options are what every bundle of one census is read with.
type Options struct {
	Tenant    string
	Catalog   *catalog.Catalog
	Allowlist *catalog.Allowlist
	Clock     clock.Clock // for the repository scan; nil is the system clock
}

var collectors = []collect.Collector{
	claudecode.Collector{}, claudedesktop.Collector{}, instructions.Collector{},
	cursor.Collector{}, codex.Collector{}, vscode.Collector{}, vscode.CopilotCollector{},
	gemini.Collector{}, openclaw.Collector{}, services.Collector{}, windsurf.Collector{},
	cline.Collector{}, cline.RooCollector{}, continuedev.Collector{}, goose.Collector{},
	zed.Collector{}, jetbrains.Collector{},
}

// CollectorVersions names each collector of this build and its version.
func CollectorVersions() map[string]string {
	m := map[string]string{}
	for _, c := range collectors {
		m[c.Name()] = c.Version()
	}
	return m
}

const (
	credentialSkip = "credential-file: metadata only"
	droppedSkip    = "dropped at import: "
)

var (
	archName   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	secretLine = regexp.MustCompile(`^` + scrub.RuleSecretInBundle + ` (.+) line (\d{1,9})(?:: .*)?$`)
	fileNumber = regexp.MustCompile(`^file (\d{1,9})$`)
)

// SecretLine writes the line of notes.txt that records a secret import found.
func SecretLine(n model.Note) string {
	return fmt.Sprintf("%s %s line %d: %s\n", n.Rule, oneLine(n.Path.Raw()), n.Line, n.Message.Raw())
}

// MaxNumberedLine is the longest line NumberedSecretLine writes.
const MaxNumberedLine = 40

// NumberedSecretLine is the line of a secret in the file with this number in
// the manifest, for when its path does not fit.
func NumberedSecretLine(file, line int) string {
	return fmt.Sprintf("%s file %d line %d\n", scrub.RuleSecretInBundle, file, min(line, 999_999_999))
}

func oneLine(s string) string {
	return strings.NewReplacer("\n", "?", "\r", "?").Replace(s)
}

type reader struct {
	opt     Options
	host    model.ID
	m       bundle.Manifest
	out     census.Bundle
	sources map[string]model.ID // the stand-in source of each file not read
	weak    map[*model.Agent]bool
	// provenBy is, for a weak agent, the agent whose presence shows it.
	provenBy map[model.ID]model.ID
}

// Bundle reads one host bundle; host is the machine import filed it under.
func Bundle(opt Options, host model.ID, name string, b *bundle.Bundle) (census.Bundle, error) {
	m := b.Manifest
	if m.Tenant != opt.Tenant {
		return census.Bundle{}, fmt.Errorf("%w: collected for another tenant", ErrRefused)
	}
	if m.BundleKind == "repo" {
		return census.Bundle{}, fmt.Errorf("%w: a repo bundle", ErrRefused)
	}
	at, err := time.Parse(time.RFC3339, m.CollectedAt)
	if err != nil {
		return census.Bundle{}, fmt.Errorf("%w: no collection time", ErrRefused)
	}
	r := &reader{opt: opt, host: host, m: m, sources: map[string]model.ID{},
		out: census.Bundle{Name: name, SHA256: b.SHA256, Host: host, CollectedAt: at, Collectors: map[string]string{}}}
	r.hostRecord(at)

	dropped := map[string]bool{}
	for _, s := range m.Skipped {
		if strings.HasPrefix(s.Reason.Raw(), droppedSkip) {
			dropped[s.Path.Raw()] = true
		}
	}
	// An entry saying a file was dropped counts only when its content is gone.
	gone := map[string]bool{}
	for i, f := range m.Files {
		if dropped[f.Path.Raw()] && len(b.Files[i]) == 0 {
			gone[f.Path.Raw()] = true
		}
	}
	r.collect(b, gone)
	r.processes(b, gone)
	r.skipped()
	r.notes(b.Notes.Raw(), gone)
	return r.out, nil
}

func (r *reader) manifestEvidence(file string) (model.ID, model.Common) {
	id := model.NewID(r.opt.Tenant, model.KindSource, file, string(r.host))
	path := "manifest.json"
	if file == "notes" {
		path = "notes.txt"
	}
	return id, model.Common{ID: id, Kind: model.KindSource, Tenant: r.opt.Tenant, Confidence: model.Declared,
		Evidence: []model.Evidence{{Source: id, Path: model.T(path)}}}
}

func (r *reader) hostRecord(at time.Time) {
	id, common := r.manifestEvidence("manifest")
	r.out.Records = append(r.out.Records, &model.Source{Common: common, Path: model.T("manifest.json"),
		Format: "json", Parse: model.ParseOK})
	h := &model.Host{Common: model.Common{ID: r.host, Kind: model.KindHost, Tenant: r.opt.Tenant,
		Confidence: model.Declared, Evidence: []model.Evidence{{Source: id, Path: model.T("manifest.json")}}},
		Hostname: r.m.Host.Hostname, OS: model.OtherOS, Users: r.m.Host.Users, CollectedAt: at}
	switch os := model.OS(r.m.Host.OS); os {
	case model.Darwin, model.Linux, model.Windows:
		h.OS = os
	}
	if a := r.m.Host.Arch.Raw(); archName.MatchString(a) {
		h.Arch = a
	}
	r.out.Records = append(r.out.Records, h)
}

// collect gives each file and each credential file to the collector that
// claims its kind, with the other files of the same tool beside it.
func (r *reader) collect(b *bundle.Bundle, gone map[string]bool) {
	trees := collect.NewTrees()
	groups := map[string][]collect.Input{}
	var order []string
	add := func(in collect.Input) {
		in.Tenant, in.Host, in.Catalog, in.Trees = r.opt.Tenant, r.host, r.opt.Catalog, trees
		tool, _, _ := strings.Cut(in.File.Kind, "/")
		if _, ok := groups[tool]; !ok {
			order = append(order, tool)
		}
		groups[tool] = append(groups[tool], in)
	}
	over := r.overLimit(gone)
	past := map[int]bool{}
	for _, p := range over {
		past[p.file] = true
	}
	for i, f := range r.m.Files {
		if f.Kind == procs.Kind || past[i] {
			continue // processes are read apart, as are files past a limit
		}
		in := collect.Input{File: collect.File{Path: f.Path, Kind: f.Kind, Scope: f.Scope, User: f.User,
			Project: f.Project, SHA256: f.SHA256, Size: f.Size, Mode: f.Mode, UID: f.UID, MTime: f.MTime,
			Truncated: f.Truncated, Siblings: f.Siblings, SiblingsCut: f.SiblingsCut}}
		if !gone[f.Path.Raw()] {
			in.Text = b.Files[i]
		}
		add(in)
	}
	for _, c := range r.m.CredentialFiles {
		add(collect.Input{File: r.credential(c)})
	}
	for _, tool := range order {
		group := groups[tool]
		// rest is the group without the current file, kept up to date in place.
		rest := slices.Clone(group[1:])
		for i, in := range group {
			if i > 0 {
				rest[i-1] = group[i-1]
			}
			if gone[in.File.Path.Raw()] && !in.File.Metadata {
				continue
			}
			in.Related = rest
			r.run(in)
		}
	}
	// Skills are shared before the unproven agents go: a shared folder's skill
	// is collected under one tool and read by others that may be the only ones there.
	r.scanOnly(b, over)
	r.shareSkills()
	r.dropUnproven()
	r.dropLoneContexts()
}

// dropLoneContexts removes the contexts of agents the bundle does not show. An
// instruction file alone does not say its tool is installed, and the census
// refuses a context without its agent.
func (r *reader) dropLoneContexts() {
	agents := map[model.ID]bool{}
	for _, rec := range r.out.Records {
		if a, ok := rec.(*model.Agent); ok {
			agents[a.ID] = true
		}
	}
	r.out.Records = slices.DeleteFunc(r.out.Records, func(rec model.Record) bool {
		c, ok := rec.(*model.Context)
		return ok && !agents[c.Agent]
	})
}

func (r *reader) run(in collect.Input) {
	var res collect.Result
	if c := claimer(in.File); c != nil {
		res = collect.Run(c, in)
		r.out.Collectors[c.Name()] = c.Version()
	} else {
		s := collect.Source(in, "", "", "", nil, false)
		s.Parse = model.ParseNotParsed
		res.Records = []model.Record{s}
	}
	unparsed := false
	for _, rec := range res.Records {
		s, ok := rec.(*model.Source)
		if !ok || s.ID != collect.SourceID(in) {
			continue
		}
		if in.File.Metadata {
			// The digest only names the file here; no content was collected.
			s.SHA256 = ""
		}
		switch s.Parse {
		case model.ParseRefused, model.ParseNotParsed, model.ParseTooLarge, model.ParseBinary:
			unparsed = true
		}
	}
	if !in.File.Metadata {
		r.out.FilesRead++
		if unparsed {
			r.out.FilesUnparsed++
		}
	}
	r.weaken(res)
	r.out.Records = append(r.out.Records, res.Records...)
	if rules, c := ruleRecords(in.File.Kind); rules != nil {
		more := rules(in)
		if len(more.Records) > 0 {
			r.out.Collectors[c.Name()] = c.Version()
		}
		r.out.Records = append(r.out.Records, more.Records...)
		res.Notes = append(res.Notes, more.Notes...)
	}
	if c := claimer(in.File); c != nil && c.Name() == "instructions" {
		r.out.Records = append(r.out.Records, r.shareInstructionFile(in, collect.SourceID(in))...)
	}
	r.out.Notes = append(r.out.Notes, res.Notes...)
}

// ruleRecords is what a tool adds to a rule file the instructions collector reads.
func ruleRecords(kind string) (func(collect.Input) collect.Result, collect.Collector) {
	switch kind {
	case windsurf.KindRules:
		return windsurf.RuleRecords, windsurf.Collector{}
	case cline.KindRules:
		return cline.RuleRecords, cline.Collector{}
	case cline.KindRooRules:
		return cline.RooRuleRecords, cline.RooCollector{}
	case continuedev.KindRules:
		return continuedev.RuleRecords, continuedev.Collector{}
	case goose.KindHints:
		return goose.RuleRecords, goose.Collector{}
	case zed.KindInstructions:
		return zed.RuleRecords, zed.Collector{}
	}
	return nil, nil
}

func claimer(f collect.File) collect.Collector {
	for _, c := range collectors {
		if c.Claims(f) {
			return c
		}
	}
	return nil
}

func (r *reader) credential(c bundle.CredentialFile) collect.File {
	sum := sha256.Sum256([]byte("credential\x00" + string(r.host) + "\x00" + c.Path.Raw()))
	f := collect.File{Path: c.Path, SHA256: hex.EncodeToString(sum[:]), Mode: c.Mode, UID: c.UID, MTime: c.MTime,
		Metadata: true, JSONKeys: c.JSONKeys, SharedFolder: c.SharedFolder}
	if c.Size != nil {
		f.Size = *c.Size
	}
	if p, ok := r.place(c.Path.Raw(), true); ok {
		f.Kind, f.Scope, f.User, f.Project = p.kind, p.scope, model.T(p.user), model.T(p.project)
	}
	return f
}

type placed struct{ kind, scope, user, project string }

// place finds the allowlist entry a displayed path came from.
func (r *reader) place(path string, credential bool) (placed, bool) {
	user, rel := "", path
	if after, ok := strings.CutPrefix(path, "~"); ok {
		user, rel, _ = strings.Cut(after, "/")
	}
	segments := strings.Split(path, "/")
	for _, root := range []string{catalog.RootFixed, catalog.RootHome, catalog.RootProject} {
		for _, e := range r.opt.Allowlist.Entries {
			if e.Root != root || e.Credential != credential {
				continue
			}
			p := placed{kind: e.Kind, scope: e.Scope, user: user}
			switch root {
			case catalog.RootFixed:
				if e.Match(path) {
					return p, true
				}
			case catalog.RootHome:
				if user != "" && e.Match(rel) {
					return p, true
				}
			default:
				n := len(segments) - strings.Count(e.Path, "/") - 1
				if n > 0 && e.Match(strings.Join(segments[n:], "/")) {
					p.project = strings.Join(segments[:n], "/")
					return p, true
				}
			}
		}
	}
	return placed{}, false
}

// standIn is the source of a file the bundle names but does not hold.
func (r *reader) standIn(path string) model.ID {
	if id, ok := r.sources[path]; ok {
		return id
	}
	s := SkippedSource(r.opt.Tenant, r.host, path)
	id := s.ID
	p, ok := r.place(path, false)
	if !ok {
		p, ok = r.place(path, true)
	}
	if r.m.BundleKind == "repo" {
		s.Collector, s.CollectorVersion = repo.Collector, repo.Version
	} else if ok {
		if c := claimer(collect.File{Kind: p.kind}); c != nil {
			s.Collector, s.CollectorVersion = c.Name(), c.Version()
		}
	}
	r.sources[path] = id
	r.out.Records = append(r.out.Records, s)
	return id
}

// SkippedSource stands for a file or folder of a host or repository that was
// not read, so that its finding is that host's or repository's own.
func SkippedSource(tenant string, host model.ID, path string) *model.Source {
	id := model.NewID(tenant, model.KindSource, "skipped", string(host), path)
	return &model.Source{Path: model.T(path), Parse: model.ParseNotParsed,
		Common: model.Common{ID: id, Kind: model.KindSource, Tenant: tenant, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: id, Path: model.T(path)}}}}
}

// skipped lists what was not collected. Files dropped at import come first and
// known config files next, so that the limit cuts the least telling.
func (r *reader) skipped() {
	var list []bundle.Skipped
	seen := map[[2]string]bool{}
	for _, s := range r.m.Skipped {
		k := [2]string{s.Path.Raw(), s.Reason.Raw()}
		if k[1] == credentialSkip {
			continue
		}
		r.out.FilesSkipped++
		if !seen[k] {
			seen[k] = true
			list = append(list, s)
		}
	}
	// Ranked once each: a hostile bundle may list very many.
	var ranked [4][]bundle.Skipped
	for _, s := range list {
		rank := 2
		if s.Reason.Raw() == instructions.SkipReason {
			rank = 3 // there may be very many, and a note counts them
		} else if strings.HasPrefix(s.Reason.Raw(), droppedSkip) {
			rank = 0
		} else if _, ok := r.place(s.Path.Raw(), false); ok {
			rank = 1
		}
		ranked[rank] = append(ranked[rank], s)
	}
	list = slices.Concat(ranked[0], ranked[1], ranked[2], ranked[3])
	for _, s := range list[:min(len(list), MaxNotes)] {
		reason := "file-not-collected"
		if strings.HasPrefix(s.Reason.Raw(), droppedSkip) {
			reason = "dropped-at-import"
		}
		r.out.Notes = append(r.out.Notes, model.Note{Rule: "MS-902", Reason: reason,
			Source: r.standIn(s.Path.Raw()), Path: s.Path, Message: s.Reason})
	}
	what := "skipped entries"
	if len(list)-len(ranked[3]) <= MaxNotes {
		what = "rule files left out"
	}
	r.more("manifest", len(list)-MaxNotes, what)
}

func (r *reader) more(file string, n int, what string) {
	if n <= 0 {
		return
	}
	id, common := r.manifestEvidence(file)
	r.out.Notes = append(r.out.Notes, model.Note{Rule: "MS-902", Reason: collect.ReasonLimits, Source: id,
		Path: common.Evidence[0].Path, Message: model.T(strconv.Itoa(n) + " more " + what + " are not listed")})
}

// notes reads notes.txt: what the collector remarked, and the secrets import
// found. The manifest, not this file, says what was skipped.
func (r *reader) notes(text string, gone map[string]bool) {
	files := map[string][]int{}
	var secrets []model.Note
	for i, f := range r.m.Files {
		if p := f.Path.Raw(); !gone[p] {
			files[oneLine(p)] = append(files[oneLine(p)], i)
		}
	}
	for _, s := range r.m.Skipped {
		why, ok := strings.CutPrefix(s.Reason.Raw(), droppedSkip)
		if p := s.Path.Raw(); ok && why != scrub.DropUnparsed && gone[p] {
			n := scrub.SecretNote(p, 0, 0)
			n.Source = r.standIn(p)
			secrets = append(secrets, n)
		}
	}
	id, common := r.manifestEvidence("notes")
	listed, rest := 0, 0
	found, told := map[string]bool{}, map[int]bool{}
	sourced := false
	for i, line := range strings.Split(text, "\n") {
		if remark, ok := strings.CutPrefix(line, "note "); ok {
			if listed == MaxNotes {
				rest++
				continue
			}
			listed++
			if !sourced {
				sourced = true
				r.out.Records = append(r.out.Records, &model.Source{Common: common, Path: model.T("notes.txt"),
					Format: "text", Parse: model.ParseOK})
			}
			r.out.Notes = append(r.out.Notes, model.Note{Rule: "MS-902", Reason: "collection-note", Source: id,
				Path: model.T("notes.txt"), Line: i + 1, Message: model.T(remark)})
			continue
		}
		m := secretLine.FindStringSubmatch(line)
		if m == nil || found[m[1]] {
			continue
		}
		at, _ := strconv.Atoi(m[2])
		if at == 0 {
			continue
		}
		found[m[1]] = true
		named := files[m[1]]
		if num := fileNumber.FindStringSubmatch(m[1]); num != nil {
			if n, _ := strconv.Atoi(num[1]); n > 0 && n <= len(r.m.Files) && !gone[r.m.Files[n-1].Path.Raw()] {
				named = append(slices.Clone(named), n-1)
			}
		}
		for _, i := range named {
			if told[i] {
				continue
			}
			told[i] = true
			f := r.m.Files[i]
			n := scrub.SecretNote(f.Path.Raw(), at, 1)
			n.Source, n.Message = model.SourceID(r.opt.Tenant, f.SHA256), model.Text{}
			secrets = append(secrets, n)
		}
	}
	r.out.Notes = append(r.out.Notes, secrets...)
	r.more("notes", rest, "collection notes")
}
