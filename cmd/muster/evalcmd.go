package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/eval"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/sim"
	"github.com/Vasant18/muster/internal/sim/worlds"
	"github.com/Vasant18/muster/internal/tenant"
)

const maxMisses = 60

// evalRun is a world taken through the commands' own code, with a temporary
// directory for everything outside the program.
type evalRun struct {
	app    app
	log    bytes.Buffer // what the steps wrote to stderr
	dir    string
	al     *catalog.Allowlist
	eng    *redact.Engine
	start  time.Time
	caller *app // where a failed step is reported
}

func (a *app) evalCmd(args []string) int {
	flags := flag.NewFlagSet("eval", flag.ContinueOnError)
	out := flags.String("out", "", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) != 1 {
		return a.usage("eval")
	}
	w, err := worlds.Build(rest[0], worldSeed)
	if err != nil {
		a.say("%s", term(err.Error()))
		return exitUsage
	}
	tenant.RestrictUmask()
	dir, err := os.MkdirTemp("", "muster-eval-*")
	if err != nil {
		return a.fail("temporary directory", err)
	}
	defer os.RemoveAll(dir)
	obs, code := a.observe(w, dir)
	if code != exitOK {
		return code
	}
	m := eval.Score(w.Truth, obs)
	for _, miss := range m.Misses[:min(len(m.Misses), maxMisses)] {
		a.say("%s", term(miss))
	}

	var report strings.Builder
	fmt.Fprintf(&report, "world %s, seed %d\n", term(w.Name), w.Seed)
	report.WriteString("One author wrote both the detection rules and the simulated worlds.\n\n")
	report.WriteString(metricLines(m))
	failures := m.Failures()
	if len(failures) == 0 {
		report.WriteString("\nthresholds: met\n")
	} else {
		report.WriteString("\nthresholds: not met\n")
		for _, f := range failures {
			fmt.Fprintf(&report, "  %s\n", term(f))
		}
	}
	if *out == "" {
		fmt.Fprint(a.stdout, report.String())
		return exitOK
	}
	if err := replaceFile(*out, []byte(report.String())); err != nil {
		return a.fail(*out, err)
	}
	return exitOK
}

func metricLines(m eval.Metrics) string {
	var b strings.Builder
	for _, r := range []struct {
		name string
		eval.Ratio
		unit string
	}{
		{"discovery", m.Discovery, "planted agents found"},
		{"precision", m.Precision, "agents seen were planted"},
		{"trifecta", m.Trifectas, "expected verdicts given"},
		{"finding", m.Findings, "expected findings raised"},
		{"owner", m.Owners, "owners right"},
		{"benign", m.Benign, "harmless agents flagged"},
		{"change", m.Changes, "planted changes seen"},
	} {
		fmt.Fprintf(&b, "%-10s %d of %d %s\n", r.name, r.Got, r.Of, r.unit)
	}
	fmt.Fprintf(&b, "shared accounts given an owner %d, forbidden results %d\n", m.SharedAsOwner, m.Forbidden)
	fmt.Fprintf(&b, "findings on clean hosts %d on %d, spurious changes %d\n", m.CleanFindings, m.CleanHosts, m.Spurious)
	return b.String()
}

// observe runs every week of every tenant of the world under dir.
func (a *app) observe(w *sim.World, dir string) ([]eval.Observation, int) {
	al, err := catalog.AllowlistRules()
	if err != nil {
		return nil, a.internal(err)
	}
	eng, err := redact.Default()
	if err != nil {
		return nil, a.internal(err)
	}
	r := &evalRun{app: *a, dir: dir, al: al, eng: eng, start: a.clock.Now().UTC().Truncate(time.Second), caller: a}
	disk := filepath.Join(dir, "world")
	if err := sim.Write(w, diskFS(disk)); err != nil {
		return nil, a.fail("temporary directory", err)
	}
	if err := setTimes(disk, r.start); err != nil {
		return nil, a.fail("temporary directory", err)
	}
	home, root := filepath.Join(dir, "home"), filepath.Join(dir, "root")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, a.fail("temporary directory", err)
	}
	r.app.stdout, r.app.stderr = &bytes.Buffer{}, &r.log
	r.app.getenv = func(k string) string {
		if k == "MUSTER_HOME" {
			return home
		}
		return ""
	}
	r.app.userHome = func() (string, error) { return filepath.Join(dir, "user"), nil }
	r.app.fixedRoot = root // nothing of this machine is collected
	r.app.goos, r.app.goarch = "darwin", "arm64"

	var obs []eval.Observation
	for _, tn := range w.Tenants {
		a.say("running %s, %d week(s)", term(tn.Slug), len(tn.Weeks))
		got, code := r.tenant(tn, filepath.Join(disk, "tenants", tn.Slug))
		if code != exitOK {
			return nil, code
		}
		obs = append(obs, got...)
	}
	return obs, exitOK
}

// failed passes on what the failed step said.
func (r *evalRun) failed(code int) int {
	r.caller.stderr.Write(r.log.Bytes())
	return code
}

func (r *evalRun) tenant(tn sim.Tenant, disk string) ([]eval.Observation, int) {
	a := &r.app
	h, err := a.home()
	if err != nil {
		return nil, r.caller.fail("temporary directory", err)
	}
	defer h.Close()
	made, err := h.Create(tn.Slug, "Example "+tn.Slug, clock.Fixed{T: r.start})
	if err != nil {
		return nil, r.caller.fail("tenant "+tn.Slug, err)
	}
	made.Close()
	t, code := a.openTenant(h, tn.Slug)
	if code != exitOK {
		return nil, r.failed(code)
	}
	defer t.Close()
	raw, err := t.Key()
	if err != nil {
		return nil, r.caller.fail("collection key", err)
	}
	keyID := tenant.KeyID(raw)
	key, err := redact.NewKey(raw)
	clear(raw)
	if err != nil {
		return nil, r.caller.fail("collection key", err)
	}

	var (
		obs  []eval.Observation
		prev *census.Snapshot
	)
	for i, week := range tn.Weeks {
		base := filepath.Join(disk, "week-"+sim.WeekName(i))
		a.clock = clock.Fixed{T: r.start.Add(time.Duration(i) * 7 * 24 * time.Hour)}
		for _, host := range week.Hosts {
			r.log.Reset()
			if code := r.host(t, key, keyID, host, filepath.Join(base, "hosts", host.Name, "home", host.User)); code != exitOK {
				return nil, r.failed(code)
			}
		}
		if err := r.owners(t, filepath.Join(base, "owners.csv")); err != nil {
			return nil, r.caller.fail("owners.csv", err)
		}

		r.log.Reset()
		snap, code := a.takeCensus(t)
		if snap == nil || code != exitOK {
			return nil, r.failed(max(code, exitRefused))
		}
		again, code := a.buildCensus(t)
		if again == nil || code != exitOK {
			return nil, r.failed(max(code, exitRefused))
		}
		o := eval.Observation{Tenant: tn.Slug, Week: i, Records: snap.Records, Findings: snap.Findings,
			StaleHosts: snap.Coverage.StaleHosts}
		repeat, err := census.Compare(snap, again)
		if err != nil {
			return nil, r.caller.internal(err)
		}
		o.Repeat = &repeat
		if prev != nil {
			diff, err := census.Compare(prev, snap)
			if err != nil {
				return nil, r.caller.internal(err)
			}
			o.Diff = &diff
		}
		for _, repository := range week.Repos {
			authors := ""
			if len(repository.Commits) > 0 {
				authors = filepath.Join(base, "authors", repository.Name+".txt")
			}
			r.log.Reset()
			s, code := a.analyseRepo(t, filepath.Join(base, "repos", repository.Name), authors)
			if s == nil {
				return nil, r.failed(code)
			}
			o.Repos = append(o.Repos, eval.Scan{Repo: repository.Name, Records: merged(s), Findings: s.result.Findings})
		}
		obs = append(obs, o)
		prev = snap
	}
	return obs, exitOK
}

// host collects one simulated home and imports the bundle.
func (r *evalRun) host(t *tenant.Tenant, key redact.Key, keyID string, host sim.Host, home string) int {
	a := &r.app
	a.hostname = func() (string, error) { return host.Name, nil }
	projects := make([]string, len(host.Projects))
	for i, p := range host.Projects {
		projects[i] = filepath.Join(home, p)
	}
	b, code := a.gather(t.Slug, r.al, key, keyID, []string{home}, projects)
	if code != exitOK {
		return code
	}
	out := filepath.Join(r.dir, "out")
	if err := os.MkdirAll(out, 0o700); err != nil {
		return a.fail(out, err)
	}
	if err := bundle.Save(out, b.name, b.data, b.sum); err != nil {
		return a.fail(b.name, err)
	}
	defer os.RemoveAll(out)
	return a.importOne(t, r.eng, kindFormats(r.al), filepath.Join(out, b.name), false)
}

// owners puts the week's owners file, or none, where the census reads it.
func (r *evalRun) owners(t *tenant.Tenant, path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		home, err := r.app.homeDir()
		if err != nil {
			return err
		}
		err = os.Remove(filepath.Join(home, "tenants", t.Slug, "owners.csv"))
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if err != nil {
		return err
	}
	return t.WriteFile("owners.csv", data)
}

// merged lists what was found in a repository with what analysis added.
func merged(s *repoScan) []model.Record {
	byID := map[model.ID]model.Record{}
	for _, x := range s.records {
		byID[x.RecordID()] = x
	}
	out := s.result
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
	records := make([]model.Record, 0, len(byID))
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		records = append(records, byID[id])
	}
	return records
}
