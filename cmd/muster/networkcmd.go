package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/network"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/tenant"
)

const networkMapFile = "network-clients.csv"

// networkCmd reads exported network logs into a stored import of aggregates.
// The logs are read once, in a stream, and are not kept.
func (a *app) networkCmd(args []string) int {
	flags := flag.NewFlagSet("import-network", flag.ContinueOnError)
	slug := flags.String("tenant", "", "")
	source := flags.String("source", "", "")
	tz := flags.String("tz", "", "")
	covers := flags.String("covers", "", "")
	filter := flags.Bool("filter-scope", false, "")
	partial := flags.Bool("partial", false, "")
	columns := columnFlags{}
	flags.Var(columns, "column", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) == 0 || !network.ValidSource(*source) {
		return a.usage("import-network")
	}
	var loc *time.Location
	if *tz != "" {
		if loc, err = time.LoadLocation(*tz); err != nil {
			a.say("--tz wants UTC or a time zone name such as Europe/Berlin")
			return exitUsage
		}
	}
	var win *network.Window
	if *covers != "" {
		from, to, ok := strings.Cut(*covers, "..")
		f, e1 := time.Parse(time.RFC3339, from)
		u, e2 := time.Parse(time.RFC3339, to)
		if !ok || e1 != nil || e2 != nil {
			a.say("--covers wants FROM..TO as RFC 3339 times")
			return exitUsage
		}
		win = &network.Window{Start: f.UTC(), End: u.UTC()}
	}
	specs, code := a.networkSpecs(*source, rest)
	if code != exitOK {
		return code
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
	set, err := t.Settings(toml.Unmarshal)
	if err != nil {
		return a.unreadable("tenant.toml", err)
	}
	if !set.ListsNetworkSource(*source) {
		a.say("refused: %s is not in network_sources of this tenant; add it to tenant.toml first", term(*source))
		return exitRefused
	}
	scope, err := network.NewScope(set.NetworkScope, set.NetworkShared)
	if err != nil {
		return a.unreadable("tenant.toml", err)
	}
	if scope.Empty() {
		a.say("refused: network_scope is empty; list the addresses and names of this tenant in tenant.toml first")
		return exitRefused
	}
	cat, err := catalog.Builtin()
	if err != nil {
		return a.internal(err)
	}
	eng, err := redact.Default()
	if err != nil {
		return a.internal(err)
	}
	var files []network.File
	for _, s := range specs {
		files = append(files, network.File{Name: filepath.Base(s.path), Kind: s.kind, Open: openRegular(s.path)})
	}
	imp, notices, err := network.Read(files, network.Options{Tenant: t.Slug, Source: *source, Now: a.clock.Now(), TZ: loc, Covers: win,
		FilterScope: *filter, Partial: *partial, Columns: columns, Scope: scope, List: cat.AIList, IsSecretLike: secretLike(eng)})
	if err != nil {
		return a.networkRefused(err)
	}
	stored, code := a.storedNetwork(t)
	if code != exitOK {
		return code
	}
	var imps []*network.Import
	for _, s := range stored {
		imps = append(imps, s.Imp)
	}
	rel, err := imp.CheckAgainst(imps)
	if err != nil {
		return a.networkRefused(err)
	}
	if rel == network.AlreadyImported {
		fmt.Fprintf(a.stdout, "network %s: already imported\n", term(*source))
		return exitOK
	}
	gz, err := network.Encode(imp)
	if err != nil {
		return a.networkRefused(err)
	}
	name := imp.FileName()
	if err := t.StoreNetwork(name, gz); err != nil {
		return a.fail(name, err)
	}
	for _, n := range notices {
		a.say("%s", term(n))
	}
	var rows int64
	dropped := 0
	for _, f := range imp.Files {
		rows += f.Rows
	}
	for _, n := range imp.Counts.Dropped {
		dropped += n
	}
	kind := "complete"
	if imp.Partial {
		kind = "partial"
	}
	fmt.Fprintf(a.stdout, "network %s: stored %s (%d file(s), %d row(s), %d dropped, %s)\n", term(*source), name, len(imp.Files), rows, dropped, kind)
	return exitOK
}

type networkSpec struct {
	kind network.Kind
	path string
}

// networkSpecs splits KIND=FILE arguments and checks each kind against the source.
func (a *app) networkSpecs(source string, specs []string) ([]networkSpec, int) {
	if len(specs) > network.MaxFiles {
		a.say("refused: %d files; the limit is %d", len(specs), network.MaxFiles)
		return nil, exitRefused
	}
	var out []networkSpec
	for _, s := range specs {
		kind, path, ok := strings.Cut(s, "=")
		if !ok || path == "" || !slices.Contains(network.Kinds, network.Kind(kind)) {
			return nil, a.usage("import-network")
		}
		if want := network.Kind(kind).SourcePrefix(); !strings.HasPrefix(source, want+":") {
			a.say("%s: a %s file needs a source that starts with %s:", term(kind), term(kind), want)
			return nil, exitUsage
		}
		out = append(out, networkSpec{network.Kind(kind), path})
	}
	return out, exitOK
}

// openRegular opens a file for streaming. A pipe or a device is refused: opening a pipe can block.
func openRegular(path string) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) {
		pre, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !pre.Mode().IsRegular() {
			return nil, errors.New("not a regular file")
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			f.Close()
			return nil, errors.New("not a regular file")
		}
		return f, nil
	}
}

// secretLike tells the importer which strings look like a token, so that none
// is stored. The key only makes the detector run; its output is thrown away.
func secretLike(eng *redact.Engine) func(string) bool {
	key, err := redact.NewKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		return func(string) bool { return true }
	}
	memo := map[string]bool{}
	return func(s string) bool {
		if v, ok := memo[s]; ok {
			return v
		}
		r := eng.Textual([]byte(s), key)
		v := r.Skipped != "" || r.Redactions > 0 || eng.MatchesShape([]byte(s))
		if len(memo) < 100_000 {
			memo[s] = v
		}
		return v
	}
}

func (a *app) networkRefused(err error) int {
	var re *network.RefusedError
	if errors.As(err, &re) {
		what := "import-network"
		if re.File != "" {
			what = re.File
		}
		a.say("%s: refused (%s): %s", term(what), term(re.Code), term(re.Reason))
		return exitRefused
	}
	return a.internal(err)
}

// storedNetwork reads every stored import of the tenant. One that cannot be
// read, or that holds another tenant's name, is reported and left out; the
// exit code says so.
func (a *app) storedNetwork(t *tenant.Tenant) ([]network.StoredImport, int) {
	root, err := t.Sub("network")
	if errors.Is(err, os.ErrNotExist) {
		return nil, exitOK
	}
	if err != nil {
		return nil, a.fail("network", err)
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, a.fail("network", err)
	}
	var out []network.StoredImport
	worst := exitOK
	for _, e := range entries {
		name := e.Name()
		if !tenant.ValidNetworkName(name) {
			continue
		}
		gz, err := t.ReadFile("network/"+name, network.MaxStoredBytes)
		if err != nil {
			worst = max(worst, a.fail(name, err))
			continue
		}
		sum := sha256.Sum256(gz)
		imp, err := network.Decode(gz)
		switch {
		case err != nil:
			a.say("%s: refused: %s", term(name), term(err.Error()))
			worst = max(worst, exitRefused)
		case imp.Tenant != t.Slug:
			a.say("%s: refused: imported for another tenant", term(name))
			worst = max(worst, exitRefused)
		case imp.FileName() != name:
			a.say("%s: refused: the name does not match what the file holds", term(name))
			worst = max(worst, exitRefused)
		default:
			out = append(out, network.StoredImport{Name: name, SHA256: hex.EncodeToString(sum[:]), Imp: imp})
		}
	}
	return out, worst
}

// networkBundles joins the stored imports to the hosts of this run. The host
// bundles gain evidence of the traffic their agents explain.
func (a *app) networkBundles(t *tenant.Tenant, opt ingest.Options, set tenant.Settings, hosts []census.Bundle) ([]census.Bundle, int) {
	stored, worst := a.storedNetwork(t)
	if len(stored) == 0 {
		return nil, worst
	}
	scope, err := network.NewScope(set.NetworkScope, set.NetworkShared)
	if err != nil {
		return nil, max(worst, a.unreadable("tenant.toml", err))
	}
	var kept []network.StoredImport
	for _, s := range stored {
		if set.ListsNetworkSource(s.Imp.Source) {
			kept = append(kept, s)
			continue
		}
		a.say("%s: left out: %s is no longer in network_sources", term(s.Name), term(s.Imp.Source))
		worst = max(worst, exitRefused)
	}
	var rows []network.MapRow
	data, err := t.ReadFile(networkMapFile, 1<<22)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, max(worst, a.unreadable(networkMapFile, err))
	default:
		var notes []string
		if rows, notes, err = network.ParseMap(data); err != nil {
			return nil, max(worst, a.unreadable(networkMapFile, err))
		}
		for _, n := range notes {
			a.say("%s", term(n))
		}
	}
	out, err := ingest.Network(opt, ingest.NetworkSettings{Scope: scope, WindowDays: set.NetworkWindowDays, AddressDays: set.NetworkAddressDays,
		HostStaleDays: set.HostStaleDays, Map: rows}, kept, hosts)
	if err != nil {
		a.say("network: refused: %s", term(err.Error()))
		return nil, max(worst, exitRefused)
	}
	return out, worst
}
