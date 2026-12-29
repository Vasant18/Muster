package main

import (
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
	"github.com/Vasant18/muster/internal/cloud"
	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/tenant"
)

type locationFlags []string

func (l *locationFlags) String() string { return "" }

func (l *locationFlags) Set(v string) error {
	if v == "" {
		return errors.New("--location wants a place")
	}
	*l = append(*l, v)
	return nil
}

// cloudCmd reads the export files of one cloud account or cluster into a
// stored import. The files are read once and not kept: the import holds only
// the fields Muster uses, after redaction.
func (a *app) cloudCmd(args []string) int {
	flags := flag.NewFlagSet("import-cloud", flag.ContinueOnError)
	slug := flags.String("tenant", "", "")
	account := flags.String("account", "", "")
	at := flags.String("exported-at", "", "")
	partial := flags.Bool("partial", false, "")
	var places locationFlags
	flags.Var(&places, "location", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) < 2 || *account == "" {
		return a.usage("import-cloud")
	}
	provider, specs := rest[0], rest[1:]
	if !cloud.ValidProvider(provider) {
		return a.usage("import-cloud")
	}
	var exported time.Time
	if *at != "" {
		if exported, err = parseExportTime(*at); err != nil {
			a.say("--exported-at wants a date (2026-01-31) or an RFC 3339 time")
			return exitUsage
		}
	}
	if len(specs) > cloud.MaxFiles {
		a.say("refused: %d files; the limit is %d", len(specs), cloud.MaxFiles)
		return exitRefused
	}
	if len(places) > cloud.MaxLocations {
		a.say("refused: %d places; the limit is %d", len(places), cloud.MaxLocations)
		return exitRefused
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
	if !set.OwnsCloudAccount(provider, *account) {
		a.say("%s:%s is not in cloud_accounts of this tenant; add it to tenant.toml first", term(provider), term(*account))
		return exitRefused
	}
	files, code := a.cloudFiles(cloud.Provider(provider), specs)
	if code != exitOK {
		return code
	}
	cat, err := catalog.Builtin()
	if err != nil {
		return a.internal(err)
	}
	eng, err := redact.Default()
	if err != nil {
		return a.internal(err)
	}
	raw, err := t.Key()
	if err != nil {
		return a.unreadable("keys/collection.key", err)
	}
	key, err := redact.NewKey(raw)
	clear(raw)
	if err != nil {
		return a.unreadable("keys/collection.key", err)
	}
	imp, notices, err := cloud.Read(files, cloud.Options{Tenant: t.Slug, Provider: cloud.Provider(provider), Account: *account,
		Locations: places, ExportedAt: exported, Now: a.clock.Now(), Partial: *partial, Catalog: cat, Engine: eng, Key: key})
	if err != nil {
		return a.cloudRefused(err)
	}
	stored, code := a.storedCloud(t)
	if code != exitOK {
		return code
	}
	mine := cloud.Locations(imp)
	for _, s := range stored[provider+":"+*account] {
		o := s.Imp
		if imp.ExportedAt.Before(o.ExportedAt) && overlaps(mine, cloud.Locations(o)) {
			a.say("refused: this export is from %s, older than the import already stored (%s) for the same place; an older export would put back what was removed since",
				imp.ExportedAt.Format(time.RFC3339), o.ExportedAt.Format(time.RFC3339))
			return exitRefused
		}
	}
	gz, redacted, err := cloud.Encode(imp, eng, key)
	if err != nil {
		return a.cloudRefused(err)
	}
	name := imp.FileName()
	if err := t.StoreCloud(name, gz); err != nil {
		return a.fail(name, err)
	}
	for _, n := range notices {
		a.say("%s", term(n))
	}
	rows := 0
	for _, f := range imp.Files {
		rows += f.Rows
	}
	kind := "complete"
	if imp.Partial {
		kind = "partial"
	}
	fmt.Fprintf(a.stdout, "cloud %s:%s: stored %s (%d file(s), %d row(s), %d place(s), %s, %d value(s) redacted)\n",
		term(provider), term(*account), name, len(imp.Files), rows, len(mine), kind, redacted)
	return exitOK
}

func overlaps(a, b []string) bool {
	return slices.ContainsFunc(a, func(x string) bool { return slices.Contains(b, x) })
}

func (a *app) cloudRefused(err error) int {
	var re *cloud.RefusedError
	if errors.As(err, &re) {
		what := "import-cloud"
		if re.File != "" {
			what = re.File
		}
		a.say("%s: refused: %s: %s", term(what), term(re.Code), term(re.Reason))
		return exitRefused
	}
	return a.internal(err)
}

// cloudFiles reads each KIND=FILE once. A file that is not a regular file, or
// that is larger than the limit, is passed on cut at the limit so the reader
// refuses it with its own count.
func (a *app) cloudFiles(provider cloud.Provider, specs []string) ([]cloud.File, int) {
	var out []cloud.File
	total := 0
	for _, spec := range specs {
		kind, path, ok := strings.Cut(spec, "=")
		if !ok || path == "" {
			return nil, a.usage("import-cloud")
		}
		if p, known := cloud.ProviderOf(cloud.Kind(kind)); !known || p != provider {
			a.say("%s: not an export kind of %s", term(kind), term(string(provider)))
			return nil, exitUsage
		}
		// A pipe or a device is refused before it is opened: opening a pipe can block.
		if pre, err := os.Stat(path); err != nil {
			return nil, a.fail(path, err)
		} else if !pre.Mode().IsRegular() {
			a.say("%s: refused: not a regular file", term(filepath.Base(path)))
			return nil, exitRefused
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, a.fail(path, err)
		}
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			f.Close()
			a.say("%s: refused: not a regular file", term(filepath.Base(path)))
			return nil, exitRefused
		}
		data, err := io.ReadAll(io.LimitReader(f, cloud.MaxFileBytes+1))
		f.Close()
		if err != nil {
			return nil, a.fail(path, err)
		}
		if total += len(data); total > cloud.MaxSetBytes {
			a.say("refused: the files together are over %d bytes", cloud.MaxSetBytes)
			return nil, exitRefused
		}
		out = append(out, cloud.File{Name: filepath.Base(path), Kind: cloud.Kind(kind), Data: data, ModTime: fi.ModTime()})
	}
	return out, exitOK
}

// storedCloud reads the stored imports of the tenant, grouped by
// provider:account, and keeps for each account only those a census reads from
// (see ingest.Needed), so that a long history is not held in memory. One that
// cannot be read is reported and left out; the exit code says so.
func (a *app) storedCloud(t *tenant.Tenant) (map[string][]ingest.CloudImport, int) {
	root, err := t.Sub("cloud")
	if err != nil {
		return nil, a.fail("cloud", err)
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, a.fail("cloud", err)
	}
	out := map[string][]ingest.CloudImport{}
	worst := exitOK
	for _, e := range entries {
		name := e.Name()
		if !tenant.ValidCloudName(name) {
			continue
		}
		gz, err := t.ReadFile("cloud/"+name, cloud.MaxStoredBytes)
		if err != nil {
			worst = max(worst, a.fail(name, err))
			continue
		}
		sum := sha256.Sum256(gz)
		imp, err := cloud.Decode(gz)
		switch {
		case err != nil:
			a.say("%s: refused: %s", term(name), term(err.Error()))
			worst = max(worst, exitRefused)
		case imp.FileName() != name:
			a.say("%s: refused: the name does not match what the file holds", term(name))
			worst = max(worst, exitRefused)
		case imp.Tenant != t.Slug:
			a.say("%s: refused: imported for another tenant", term(name))
			worst = max(worst, exitRefused)
		default:
			k := string(imp.Provider) + ":" + imp.Account
			out[k] = ingest.Needed(append(out[k], ingest.CloudImport{Name: name, SHA256: hex.EncodeToString(sum[:]), Imp: imp}))
		}
	}
	return out, worst
}
