package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/store"
	"github.com/Vasant18/muster/internal/tenant"
)

const (
	acceptedMax = 1 << 20
	sidecarMax  = 1 << 10
)

func (a *app) censusCmd(args []string) int {
	flags := flag.NewFlagSet("census", flag.ContinueOnError)
	slug := flags.String("tenant", "", "")
	var failOn threshold
	flags.Var(&failOn, "fail-on", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) != 0 {
		return a.usage("census")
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

	snap, code := a.takeCensus(t)
	if snap == nil {
		return code
	}
	return max(code, failOn.code(snap.Findings))
}

// takeCensus stores a census of the tenant and prints its summary line. The
// snapshot is nil when none was taken; the code is the worst of the bundles.
func (a *app) takeCensus(t *tenant.Tenant) (*census.Snapshot, int) {
	snap, worst := a.buildCensus(t)
	if snap == nil {
		return nil, worst
	}
	data, err := snap.Encode()
	if err != nil {
		return nil, a.internal(err)
	}
	st, done, err := snapshots(t)
	if err != nil {
		return nil, a.fail("snapshots", err)
	}
	defer done()
	name, err := st.Write(data)
	if errors.Is(err, store.ErrExists) {
		name = store.Name(snap.TakenAt, data)
	} else if err != nil {
		return nil, a.fail("snapshots", err)
	}
	fmt.Fprintf(a.stdout, "snapshot %s: %d host(s), %d finding(s)\n", term(name), len(snap.Inputs), len(snap.Findings))
	return snap, worst
}

// buildCensus is takeCensus without storing or printing.
func (a *app) buildCensus(t *tenant.Tenant) (*census.Snapshot, int) {
	cat, err := catalog.Builtin()
	if err != nil {
		return nil, a.internal(err)
	}
	al, err := catalog.AllowlistRules()
	if err != nil {
		return nil, a.internal(err)
	}
	set, err := t.Settings(toml.Unmarshal)
	if err != nil {
		return nil, a.unreadable("tenant.toml", err)
	}
	accepted, err := readAccepted(t)
	if err != nil {
		return nil, a.unreadable("accepted.toml", err)
	}
	inputs, code := a.censusInputs(t)
	if code != exitOK {
		return nil, code
	}
	st, done, err := snapshots(t)
	if err != nil {
		return nil, a.fail("snapshots", err)
	}
	defer done()
	previous, err := latestCensus(st)
	if err != nil {
		return nil, a.unreadable("the latest snapshot", err)
	}
	bundles, worst := a.hostBundles(t, ingest.Options{Tenant: t.Slug, Catalog: cat, Allowlist: al}, previous)
	if len(bundles) == 0 {
		a.say("no usable bundle; add one with muster import")
		return nil, max(worst, exitRefused)
	}
	snap, err := census.Take(census.Options{Tenant: t.Slug, Muster: version, Clock: a.clock,
		Settings: census.Settings{HostStaleDays: set.HostStaleDays, RegistryStaleDays: set.RegistryStaleDays,
			AcceptMaxDays: set.AcceptMaxDays, ExpectedHosts: set.ExpectedHosts, SkillSourcesAllowed: set.SkillSourcesAllowed},
		Catalog: cat, CatalogVersion: cat.Version, Weights: inputs.weights, Accepted: accepted,
		Owners: inputs.owners, Registry: inputs.registry}, bundles, previous)
	if errors.Is(err, census.ErrInput) || errors.Is(err, census.ErrAccepted) {
		return nil, a.unreadable("census", err)
	}
	if err != nil {
		return nil, a.internal(err)
	}
	return snap, worst
}

func snapshots(t *tenant.Tenant) (*store.Store, func(), error) {
	root, err := t.Sub("snapshots")
	if err != nil {
		return nil, nil, err
	}
	return store.New(root, t.Slug), func() { root.Close() }, nil
}

// unreadable reports a tenant file the census cannot go on without.
func (a *app) unreadable(what string, err error) int {
	if refusedErr(err) {
		return a.fail(what, err)
	}
	a.say("%s: refused: %s", term(what), term(err.Error()))
	return exitRefused
}

func readAccepted(t *tenant.Tenant) ([]census.Acceptance, error) {
	data, err := t.ReadFile(acceptedFile, acceptedMax)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return census.ParseAccepted(data)
}

func latestCensus(st *store.Store) (*census.Snapshot, error) {
	name, err := st.Latest()
	if err != nil || name == "" {
		return nil, err
	}
	data, err := st.Read(name)
	if err != nil {
		return nil, err
	}
	return census.Decode(data)
}

// hostBundles reads the newest usable stored bundle of each host. The second
// result is the exit code for the bundles that could not be used.
func (a *app) hostBundles(t *tenant.Tenant, opt ingest.Options, previous *census.Snapshot) ([]census.Bundle, int) {
	root, err := t.Sub("bundles")
	if err != nil {
		return nil, a.fail("bundles", err)
	}
	defer root.Close()
	hosts, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, a.fail("bundles", err)
	}
	last := map[model.ID]time.Time{}
	if previous != nil {
		for _, in := range previous.Inputs {
			if in.CollectedAt.After(last[in.Host]) {
				last[in.Host] = in.CollectedAt
			}
		}
	}
	limit := a.clock.Now().Add(census.MaxClockSkew)
	var out []census.Bundle
	worst := exitOK
	seen := map[string]bool{}
	for _, dir := range hosts {
		host := model.ID(dir.Name())
		if !dir.IsDir() || !host.Valid() || host.Kind() != model.KindHost {
			continue
		}
		files, err := fs.ReadDir(root.FS(), dir.Name())
		if err != nil {
			worst = max(worst, a.fail(dir.Name(), err))
			continue
		}
		var newest *bundle.Bundle
		var newestName string
		var newestAt time.Time
		for _, f := range files {
			name := f.Name()
			if !bundle.ValidName(name) {
				continue
			}
			b, err := storedBundle(t, "bundles/"+dir.Name()+"/"+name, name)
			if err != nil {
				worst = max(worst, a.fail(name, err))
				continue
			}
			at, err := time.Parse(time.RFC3339, b.Manifest.CollectedAt)
			switch {
			case err != nil:
				a.say("%s: refused: no collection time", term(name))
				worst = max(worst, exitRefused)
			case at.After(limit):
				a.say("%s: refused: collected in the future; check the clock of that machine", term(name))
				worst = max(worst, exitRefused)
			case newest == nil || !at.Before(newestAt):
				newest, newestName, newestAt = b, name, at
			}
		}
		if newest == nil || seen[newest.SHA256] {
			continue
		}
		if newestAt.Before(last[host]) {
			a.say("%s: left out: the last census read a newer bundle of this machine", term(newestName))
			worst = max(worst, exitRefused)
			continue
		}
		cb, err := ingest.Bundle(opt, host, newestName, newest)
		if err != nil {
			a.say("%s: refused: %s", term(newestName), term(err.Error()))
			worst = max(worst, exitRefused)
			continue
		}
		seen[newest.SHA256] = true
		out = append(out, cb)
	}
	return out, worst
}

// storedBundle reads a stored bundle and checks it against the digest written
// when it was imported.
func storedBundle(t *tenant.Tenant, rel, name string) (*bundle.Bundle, error) {
	lim := bundle.DefaultLimits()
	data, err := t.ReadFile(rel, lim.MaxTotal)
	if err != nil {
		return nil, err
	}
	want, err := t.ReadFile(rel+".sha256", sidecarMax)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if !bytes.Equal(want, bundle.Sidecar(hex.EncodeToString(sum[:]), name)) {
		return nil, refuse("its digest is not the one recorded at import")
	}
	return bundle.Read(bytes.NewReader(data), lim)
}
