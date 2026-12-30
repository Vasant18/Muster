package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/cloud"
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
	if code := a.storeCensus(t, snap, data); code != exitOK {
		return nil, code
	}
	return snap, worst
}

// storeCensus writes the encoded snapshot, which a census may already hold, and
// prints its summary line.
func (a *app) storeCensus(t *tenant.Tenant, snap *census.Snapshot, data []byte) int {
	st, done, err := snapshots(t)
	if err != nil {
		return a.fail("snapshots", err)
	}
	defer done()
	name, err := st.Write(data)
	if errors.Is(err, store.ErrExists) {
		name = store.Name(snap.TakenAt, data)
	} else if err != nil {
		return a.fail("snapshots", err)
	}
	repos, accounts, flows, sources, clouds := 0, 0, 0, 0, 0
	for _, in := range snap.Inputs {
		switch {
		case in.Network != "":
			sources++
		case in.Repo != "":
			repos++
		case in.SaaS != "":
			accounts++
		case in.LowCode != "":
			flows++
		case in.Cloud != nil:
			clouds++
		}
	}
	also := ""
	if repos > 0 {
		also = fmt.Sprintf(", %d repo(s)", repos)
	}
	if accounts > 0 {
		also += fmt.Sprintf(", %d SaaS account(s)", accounts)
	}
	if flows > 0 {
		also += fmt.Sprintf(", %d low-code account(s)", flows)
	}
	if sources > 0 {
		also += fmt.Sprintf(", %d network source(s)", sources)
	}
	if clouds > 0 {
		also += fmt.Sprintf(", %d cloud account(s)", clouds)
	}
	fmt.Fprintf(a.stdout, "snapshot %s: %d host(s)%s, %d finding(s)\n", term(name), len(snap.Inputs)-repos-accounts-flows-sources-clouds, also, len(snap.Findings))
	return exitOK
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
	opt := ingest.Options{Tenant: t.Slug, Catalog: cat, Allowlist: al, Clock: a.clock}
	bundles, worst := a.hostBundles(t, opt, previous)
	networks, code := a.networkBundles(t, opt, set, bundles)
	worst = max(worst, code)
	repos, code := a.repoBundles(t, opt, previous)
	bundles, worst = append(bundles, repos...), max(worst, code)
	accounts, code := a.saasBundles(t, opt, set, previous)
	bundles, worst = append(bundles, accounts...), max(worst, code)
	flows, code := a.lowcodeBundles(t, opt, set, previous)
	bundles, worst = append(bundles, flows...), max(worst, code)
	bundles = append(bundles, networks...)
	aiVersion := ""
	if len(networks) > 0 {
		aiVersion = cat.AIList.Version
	}
	clouds, code := a.cloudBundles(t, opt, set, previous)
	bundles, worst = append(bundles, clouds...), max(worst, code)
	if len(bundles) == 0 {
		a.say("no usable bundle; add one with muster import")
		return nil, max(worst, exitRefused)
	}
	snap, err := census.Take(census.Options{Tenant: t.Slug, Muster: version, Clock: a.clock,
		Settings: census.Settings{HostStaleDays: set.HostStaleDays, RegistryStaleDays: set.RegistryStaleDays,
			AcceptMaxDays: set.AcceptMaxDays, ExpectedHosts: set.ExpectedHosts, SkillSourcesAllowed: set.SkillSourcesAllowed},
		Catalog: cat, CatalogVersion: cat.Version, AIDomains: aiVersion, Weights: inputs.weights, Accepted: accepted,
		Owners: inputs.owners, Registry: inputs.registry, CodeLinks: inputs.codeLinks}, bundles, previous)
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
	last := lastRead(previous)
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
		usable, code := a.usableBundles(t, "bundles/"+dir.Name(), files)
		worst = max(worst, code)
		if len(usable) == 0 {
			continue
		}
		newest := usable[len(usable)-1]
		if seen[newest.b.SHA256] {
			continue
		}
		if newest.at.Before(last[host]) {
			a.say("%s: left out: the last census read a newer bundle of this machine", term(newest.name))
			worst = max(worst, exitRefused)
			continue
		}
		cb, err := ingest.Bundle(opt, host, newest.name, newest.b)
		if err != nil {
			a.say("%s: refused: %s", term(newest.name), term(err.Error()))
			worst = max(worst, exitRefused)
			continue
		}
		seen[newest.b.SHA256] = true
		out = append(out, cb)
	}
	return out, worst
}

// repoBundles reads the newest usable stored bundle of each repository.
func (a *app) repoBundles(t *tenant.Tenant, opt ingest.Options, previous *census.Snapshot) ([]census.Bundle, int) {
	root, err := t.Sub("repos")
	if errors.Is(err, os.ErrNotExist) {
		return nil, exitOK
	}
	if err != nil {
		return nil, a.fail("repos", err)
	}
	defer root.Close()
	files, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, a.fail("repos", err)
	}
	usable, worst := a.usableBundles(t, "repos", files)
	newest := map[string]storedAt{}
	for _, s := range usable {
		if s.b.Manifest.Repo == nil {
			a.say("%s: refused: not a repo bundle", term(s.name))
			worst = max(worst, exitRefused)
			continue
		}
		newest[s.b.Manifest.Repo.Name.Raw()] = s
	}
	last := lastRead(previous)
	var out []census.Bundle
	for _, name := range slices.Sorted(maps.Keys(newest)) {
		s := newest[name]
		if s.at.Before(last[census.RepoScope(t.Slug, name)]) {
			a.say("%s: left out: the last census read a newer scan of this repository", term(s.name))
			worst = max(worst, exitRefused)
			continue
		}
		cb, err := ingest.Repo(opt, s.name, s.b)
		if err != nil {
			a.say("%s: refused: %s", term(s.name), term(err.Error()))
			worst = max(worst, exitRefused)
			continue
		}
		out = append(out, cb)
	}
	return out, worst
}

// saasBundles reads the newest stored import of each SaaS account the tenant
// lists. A partial one is joined with the last complete import of that account.
func (a *app) saasBundles(t *tenant.Tenant, opt ingest.Options, set tenant.Settings, previous *census.Snapshot) ([]census.Bundle, int) {
	stored, worst := a.storedSaaS(t)
	type account struct{ vendor, id string }
	newest := map[account]ingest.SaaSImport{}
	complete := map[account]ingest.SaaSImport{}
	for _, s := range stored { // oldest first
		k := account{s.Imp.Vendor, s.Imp.Account}
		newest[k] = s
		if !s.Imp.Partial {
			complete[k] = s
		}
	}
	last := lastRead(previous)
	var out []census.Bundle
	for _, k := range slices.SortedFunc(maps.Keys(newest), func(x, y account) int {
		return strings.Compare(x.vendor+":"+x.id, y.vendor+":"+y.id)
	}) {
		s := newest[k]
		if !set.OwnsSaaSAccount(k.vendor, k.id) {
			a.say("%s: left out: %s:%s is no longer in saas_accounts", term(s.Name), term(k.vendor), term(k.id))
			worst = max(worst, exitRefused)
			continue
		}
		if s.Imp.ExportedAt.Before(last[census.SaaSScope(t.Slug, k.vendor, k.id)]) {
			a.say("%s: left out: the last census read a newer import of this account", term(s.Name))
			worst = max(worst, exitRefused)
			continue
		}
		var earlier *ingest.SaaSImport
		if c, ok := complete[k]; ok && s.Imp.Partial {
			earlier = &c
		}
		cb, err := ingest.SaaS(opt, s, earlier)
		if err != nil {
			a.say("%s: refused: %s", term(s.Name), term(err.Error()))
			worst = max(worst, exitRefused)
			continue
		}
		out = append(out, cb)
	}
	return out, worst
}

// lowcodeBundles reads the newest stored import of each low-code account the
// tenant lists. A partial one is joined with the last complete import of that
// account.
func (a *app) lowcodeBundles(t *tenant.Tenant, opt ingest.Options, set tenant.Settings, previous *census.Snapshot) ([]census.Bundle, int) {
	stored, worst := a.storedLowCode(t)
	type account struct{ platform, id string }
	newest := map[account]ingest.LowCodeImport{}
	complete := map[account]ingest.LowCodeImport{}
	for _, s := range stored { // oldest first
		k := account{s.Imp.Platform, s.Imp.Account}
		newest[k] = s
		if !s.Imp.Partial {
			complete[k] = s
		}
	}
	last := lastRead(previous)
	var out []census.Bundle
	for _, k := range slices.SortedFunc(maps.Keys(newest), func(x, y account) int {
		return strings.Compare(x.platform+":"+x.id, y.platform+":"+y.id)
	}) {
		s := newest[k]
		if !set.OwnsLowCodeAccount(k.platform, k.id) {
			a.say("%s: left out: %s:%s is no longer in lowcode_accounts", term(s.Name), term(k.platform), term(k.id))
			worst = max(worst, exitRefused)
			continue
		}
		if s.Imp.ExportedAt.Before(last[census.LowCodeScope(t.Slug, k.platform, k.id)]) {
			a.say("%s: left out: the last census read a newer import of this account", term(s.Name))
			worst = max(worst, exitRefused)
			continue
		}
		var earlier *ingest.LowCodeImport
		if c, ok := complete[k]; ok && s.Imp.Partial {
			earlier = &c
		}
		cb, err := ingest.LowCode(opt, s, earlier)
		if err != nil {
			a.say("%s: refused: %s", term(s.Name), term(err.Error()))
			worst = max(worst, exitRefused)
			continue
		}
		out = append(out, cb)
	}
	return out, worst
}

// cloudBundles reads the stored imports of each cloud account the tenant lists
// into one bundle per account.
func (a *app) cloudBundles(t *tenant.Tenant, opt ingest.Options, set tenant.Settings, previous *census.Snapshot) ([]census.Bundle, int) {
	stored, worst := a.storedCloud(t)
	keys := slices.Sorted(maps.Keys(stored))
	var owned []string
	var all []*cloud.Import
	for _, k := range keys {
		provider, id, _ := strings.Cut(k, ":")
		if !set.OwnsCloudAccount(provider, id) {
			a.say("%s: left out: %s:%s is no longer in cloud_accounts", term(stored[k][0].Name), term(provider), term(id))
			worst = max(worst, exitRefused)
			continue
		}
		owned = append(owned, k)
		for _, s := range stored[k] {
			all = append(all, s.Imp)
		}
	}
	links := cloud.NewLinks(t.Slug, all...)
	last := lastRead(previous)
	var out []census.Bundle
	for _, k := range owned {
		provider, id, _ := strings.Cut(k, ":")
		cb, err := ingest.Cloud(opt, stored[k], links)
		if err != nil {
			a.say("%s: refused: %s", term(stored[k][0].Name), term(err.Error()))
			worst = max(worst, exitRefused)
			continue
		}
		if cb.CollectedAt.Before(last[census.CloudScope(t.Slug, provider, id)]) {
			a.say("%s: left out: the last census read a newer import of this account", term(cb.Name))
			worst = max(worst, exitRefused)
			continue
		}
		out = append(out, cb)
	}
	return out, worst
}

func lastRead(previous *census.Snapshot) map[model.ID]time.Time {
	last := map[model.ID]time.Time{}
	if previous != nil {
		for _, in := range previous.Inputs {
			if in.CollectedAt.After(last[in.Host]) {
				last[in.Host] = in.CollectedAt
			}
		}
	}
	return last
}

type storedAt struct {
	b    *bundle.Bundle
	name string
	at   time.Time
}

// usableBundles reads the stored bundles of one directory, oldest first.
func (a *app) usableBundles(t *tenant.Tenant, dir string, files []fs.DirEntry) ([]storedAt, int) {
	limit := a.clock.Now().Add(census.MaxClockSkew)
	var out []storedAt
	worst := exitOK
	for _, f := range files {
		name := f.Name()
		if !bundle.ValidName(name) {
			continue
		}
		b, err := storedBundle(t, dir+"/"+name, name)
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
		default:
			out = append(out, storedAt{b: b, name: name, at: at})
		}
	}
	slices.SortStableFunc(out, func(a, b storedAt) int { return a.at.Compare(b.at) })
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
