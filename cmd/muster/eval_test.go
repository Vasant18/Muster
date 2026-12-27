package main

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/eval"
	"github.com/Vasant18/muster/internal/export"
	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/repo"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/sim"
	"github.com/Vasant18/muster/internal/sim/worlds"
)

const (
	evalSeed   = 1
	largeLimit = 60 * time.Second
)

type diskFS string

func (d diskFS) path(name string) (string, error) {
	p := filepath.Join(string(d), filepath.FromSlash(name))
	return p, os.MkdirAll(filepath.Dir(p), 0o700)
}

func (d diskFS) WriteFile(name string, data []byte, mode fs.FileMode) error {
	p, err := d.path(name)
	if err != nil {
		return err
	}
	if err := os.WriteFile(p, data, mode.Perm()); err != nil {
		return err
	}
	return os.Chmod(p, mode.Perm())
}

func (d diskFS) Symlink(target, name string) error {
	p, err := d.path(name)
	if err != nil {
		return err
	}
	return os.Symlink(target, p)
}

// simRun is one world taken through collect, import and census.
type simRun struct {
	world   *sim.World
	obs     []eval.Observation
	outputs map[string][]byte // everything muster wrote or rendered
	shown   []string          // the outputs a person opens
	census  time.Duration     // the slowest census command
}

var simRuns sync.Map

type once struct {
	sync.Once
	run *simRun // nil when the run failed
}

// simulate runs a world once; the tests that look at it share the result.
func simulate(t *testing.T, name string) *simRun {
	t.Helper()
	v, _ := simRuns.LoadOrStore(name, &once{})
	o := v.(*once)
	o.Do(func() { o.run = runWorld(t, name) })
	if o.run == nil {
		t.Fatalf("the %s run failed in another test", name)
	}
	return o.run
}

func runWorld(t *testing.T, name string) *simRun {
	t.Helper()
	w, err := worlds.Build(name, evalSeed)
	if err != nil {
		t.Fatal(err)
	}
	disk := t.TempDir()
	if err := sim.Write(w, diskFS(disk)); err != nil {
		t.Fatal(err)
	}
	ta := newTestApp(t)
	ta.goos = "darwin"
	ta.fixedRoot = t.TempDir() // so that nothing of this machine is collected

	run := &simRun{world: w, outputs: map[string][]byte{}}
	do := func(args ...string) {
		t.Helper()
		if c := ta.do(args...); c != exitOK {
			t.Fatalf("%v: exit %d: %s", args, c, ta.err.String())
		}
	}
	cat := value(catalog.Builtin())
	al := value(catalog.AllowlistRules())

	for _, tn := range w.Tenants {
		do("tenant", "init", tn.Slug, "--name", "Example "+tn.Slug)
		kits := filepath.Join(ta.dir, "kits", tn.Slug)
		ta.clock = clock.Fixed{T: t0}
		do("tenant", "kit", "--tenant", tn.Slug, "--out", kits)
		found, _ := filepath.Glob(filepath.Join(kits, "kit-*"))
		if len(found) != 1 {
			t.Fatalf("kits: %v", found)
		}
		key := filepath.Join(found[0], "collect.key")

		var prev *census.Snapshot
		for i, week := range tn.Weeks {
			base := filepath.Join(disk, "tenants", tn.Slug, "week-"+sim.WeekName(i))
			now := t0.Add(time.Duration(i) * 7 * 24 * time.Hour)
			ta.clock = clock.Fixed{T: now}
			for _, h := range week.Hosts {
				ta.hostname = func() (string, error) { return h.Name, nil }
				out := filepath.Join(ta.dir, "out", tn.Slug, sim.WeekName(i), h.Name)
				args := []string{"collect", "--tenant", tn.Slug, "--key", key, "--out", out,
					"--home", filepath.Join(base, "hosts", h.Name, "home", h.User)}
				for _, p := range h.Projects {
					args = append(args, "--projects", filepath.Join(base, "hosts", h.Name, "home", h.User, p))
				}
				do(args...)
				do("import", "--tenant", tn.Slug, onlyBundle(t, out))
			}
			start := time.Now()
			do("census", "--tenant", tn.Slug)
			run.census = max(run.census, time.Since(start))

			// No command reads an owners file, so the scored census is taken here.
			owners := readOwners(t, base)
			take := func(previous *census.Snapshot) *census.Snapshot {
				t.Helper()
				bundles := importedBundles(t, ta, tn.Slug, ingest.Options{Tenant: tn.Slug, Catalog: cat, Allowlist: al}, previous)
				s, err := census.Take(census.Options{Tenant: tn.Slug, Muster: version, Clock: ta.clock,
					Catalog: cat, CatalogVersion: cat.Version, Weights: analysis.DefaultWeights(), Owners: owners},
					bundles, previous)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			snap := take(prev)
			o := eval.Observation{Tenant: tn.Slug, Week: i, Records: snap.Records, Findings: snap.Findings,
				StaleHosts: snap.Coverage.StaleHosts}
			repeat := value(census.Compare(snap, take(snap)))
			o.Repeat = &repeat
			if prev != nil {
				diff := value(census.Compare(prev, snap))
				o.Diff = &diff
			}
			for _, r := range week.Repos {
				scan, records := scanRepo(t, tn.Slug, filepath.Join(base, "repos", r.Name), r, cat, owners, now)
				o.Repos = append(o.Repos, scan)
				run.render(t, tn.Slug+"/"+sim.WeekName(i)+"/repo-"+r.Name, report.Snapshot{Tenant: tn.Slug,
					TakenAt: now, Records: records, Findings: scan.Findings}, cat)
			}
			run.obs = append(run.obs, o)
			run.outputs[tn.Slug+"/"+sim.WeekName(i)+"/snapshot.json"] = value(snap.Encode())
			run.render(t, tn.Slug+"/"+sim.WeekName(i), reportSnapshot(snap), cat)
			prev = snap
		}
	}

	run.outputs["stdout.txt"] = slices.Clone(ta.out.Bytes())
	run.outputs["stderr.txt"] = slices.Clone(ta.err.Bytes())
	run.shown = append(run.shown, "stdout.txt", "stderr.txt")
	written := 0
	err = filepath.WalkDir(ta.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
			z, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				return err
			}
			if data, err = io.ReadAll(z); err != nil {
				return err
			}
		}
		rel, err := filepath.Rel(ta.dir, p)
		if err != nil {
			return err
		}
		run.outputs["disk/"+filepath.ToSlash(rel)] = data
		written++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if written == 0 {
		t.Fatal("nothing was written")
	}
	return run
}

func (r *simRun) render(t *testing.T, prefix string, s report.Snapshot, cat *catalog.Catalog) {
	t.Helper()
	for name, data := range map[string][]byte{
		"report.html": report.HTML(s, nil, cat),
		"report.md":   report.Markdown(s, nil, cat),
		"audit.csv":   report.AuditCSV(s, cat),
		"census.json": value(report.CensusJSON(s, cat)),
		"plan.md":     export.Plan(s, cat),
	} {
		r.outputs[prefix+"/"+name] = data
		r.shown = append(r.shown, prefix+"/"+name)
	}
}

func reportSnapshot(s *census.Snapshot) report.Snapshot {
	out := report.Snapshot{Tenant: s.Tenant, Org: model.T("Example " + s.Tenant), TakenAt: s.TakenAt, Muster: s.Muster,
		CatalogVersion: s.Versions.Catalog, Collectors: s.Versions.Collectors, Records: s.Records, Findings: s.Findings,
		Coverage: report.Coverage{HostsCollected: s.Coverage.HostsCollected, FilesRead: s.Coverage.FilesRead,
			FilesSkipped: s.Coverage.FilesSkipped, FilesUnparsed: s.Coverage.FilesUnparsed, StaleHosts: s.Coverage.StaleHosts}}
	for _, in := range s.Inputs {
		out.Inputs = append(out.Inputs, report.Bundle{Tenant: s.Tenant, Name: model.T(in.Bundle), SHA256: in.SHA256,
			Host: in.Host, CollectedAt: in.CollectedAt})
	}
	for _, x := range s.Scores {
		sc := analysis.Score{Agent: x.Subject, Value: x.Score}
		for _, p := range x.Parts {
			sc.Parts = append(sc.Parts, analysis.Part{Finding: p.Finding, Rule: p.Rule, Points: p.Points})
		}
		for _, m := range x.Modifiers {
			sc.Modifiers = append(sc.Modifiers, analysis.Modifier{Name: m.Name, Factor: m.Factor})
		}
		out.Scores = append(out.Scores, sc)
	}
	return out
}

func importedBundles(t *testing.T, ta *testApp, slug string, opt ingest.Options, previous *census.Snapshot) []census.Bundle {
	t.Helper()
	h, err := ta.home()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	tn, err := h.Open(slug)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	bundles, code := ta.hostBundles(tn, opt, previous)
	if code != exitOK {
		t.Fatalf("bundles: exit %d: %s", code, ta.err.String())
	}
	return bundles
}

func readOwners(t *testing.T, week string) []analysis.OwnerEntry {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(week, "owners.csv"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var out []analysis.OwnerEntry
	for _, row := range rows[1:] {
		shared, _ := strconv.ParseBool(row[3])
		out = append(out, analysis.OwnerEntry{Account: row[0], Principal: model.T(row[1]),
			Team: model.T(row[2]), Shared: shared})
	}
	return out
}

// scanRepo reads one repository from disk; no command does that yet.
func scanRepo(t *testing.T, tenant, dir string, r sim.Repo, cat *catalog.Catalog, owners []analysis.OwnerEntry,
	now time.Time) (eval.Scan, []model.Record) {
	t.Helper()
	var files []repo.File
	for _, f := range r.Files {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Path)))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, repo.File{Path: f.Path, Data: data})
	}
	res := repo.Scan(repo.Input{Tenant: tenant, Repo: r.Name, Files: files, Catalog: cat, Clock: clock.Fixed{T: now}})
	var authors []analysis.Commit
	if len(r.Commits) > 0 {
		data, err := os.ReadFile(filepath.Join(dir, "..", "..", "authors", r.Name+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		var notes []model.Note
		if authors, notes = repo.ParseAuthors(data); len(notes) > 0 {
			t.Fatalf("authors: %+v", notes)
		}
	}
	out := analysis.Run(analysis.Input{Records: res.Records, Notes: res.Notes, Catalog: cat,
		Weights: analysis.DefaultWeights(), Owners: owners, Authors: authors, Now: now})
	byID := map[model.ID]model.Record{}
	for _, x := range res.Records {
		byID[x.RecordID()] = x
	}
	for i := range out.Agents {
		byID[out.Agents[i].ID] = &out.Agents[i]
	}
	for i := range out.Contexts {
		byID[out.Contexts[i].ID] = &out.Contexts[i]
	}
	for i := range out.Capabilities {
		byID[out.Capabilities[i].ID] = &out.Capabilities[i]
	}
	for i := range out.Owners {
		byID[out.Owners[i].ID] = &out.Owners[i]
	}
	var records []model.Record
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		records = append(records, byID[id])
	}
	return eval.Scan{Repo: r.Name, Records: records, Findings: out.Findings}, records
}

// value is for calls that only fail when the test itself is wrong.
func value[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func evalWorlds(t *testing.T) []string {
	if testing.Short() {
		return []string{"small-office"}
	}
	return worlds.Names()
}

func TestEvalThresholds(t *testing.T) {
	var total eval.Metrics
	for _, name := range evalWorlds(t) {
		t.Run(name, func(t *testing.T) {
			r := simulate(t, name)
			m := eval.Score(r.world.Truth, r.obs)
			total.Add(m)
			for _, miss := range m.Misses[:min(len(m.Misses), 60)] {
				t.Log(miss)
			}
			for _, f := range m.Failures() {
				t.Error(f)
			}
			t.Logf("discovery %v precision %v trifecta %v finding %v owner %v benign %v change %v, slowest census %v",
				m.Discovery, m.Precision, m.Trifectas, m.Findings, m.Owners, m.Benign, m.Changes, r.census.Round(time.Millisecond))
			if name == "large" && r.census > largeLimit {
				t.Errorf("census took %v, limit %v", r.census, largeLimit)
			}
		})
	}
	t.Logf("all worlds: %+v", total.Failures())
}

func TestNoWorldSecretAnywhere(t *testing.T) {
	for _, name := range evalWorlds(t) {
		t.Run(name, func(t *testing.T) {
			r := simulate(t, name)
			if name == "secrets" && len(r.world.Truth.Secrets) == 0 {
				t.Fatal("no secret was planted")
			}
			rest, leaks := eval.Excuse(r.outputs, r.world.Truth.Gaps)
			if !slices.ContainsFunc(slices.Collect(maps.Keys(rest)), func(n string) bool { return strings.HasSuffix(n, ".muster.tgz") }) {
				t.Fatal("no bundle was scanned")
			}
			leaks = append(leaks, eval.Leaks(rest, r.world.Truth.Secrets)...)
			for _, l := range leaks[:min(len(leaks), 40)] {
				t.Error(l)
			}
			if len(leaks) > 40 {
				t.Errorf("and %d more", len(leaks)-40)
			}
		})
	}
}

func TestOutputsAreInert(t *testing.T) {
	for _, name := range evalWorlds(t) {
		t.Run(name, func(t *testing.T) {
			r := simulate(t, name)
			bad := 0
			for _, out := range r.shown {
				for _, problem := range eval.Active(out, r.outputs[out], r.world.Truth.HostileStrings) {
					if bad++; bad <= 40 {
						t.Error(problem)
					}
				}
			}
			if bad > 40 {
				t.Errorf("and %d more", bad-40)
			}
		})
	}
}
