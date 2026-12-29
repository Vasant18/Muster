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

	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/saas"
	"github.com/Vasant18/muster/internal/tenant"
)

type columnFlags map[string]string

func (c columnFlags) String() string { return "" }

func (c columnFlags) Set(v string) error {
	field, header, ok := strings.Cut(v, "=")
	if !ok || field == "" || header == "" {
		return errors.New("--column wants FIELD=HEADER")
	}
	if _, dup := c[field]; dup {
		return errors.New("--column " + field + " was given twice")
	}
	c[field] = header
	return nil
}

// saasCmd reads the export files of one SaaS account into a stored import.
// The files are read once and not kept: the import holds only the fields
// Muster uses, after redaction.
func (a *app) saasCmd(args []string) int {
	flags := flag.NewFlagSet("import-saas", flag.ContinueOnError)
	slug := flags.String("tenant", "", "")
	account := flags.String("account", "", "")
	at := flags.String("exported-at", "", "")
	partial := flags.Bool("partial", false, "")
	columns := columnFlags{}
	flags.Var(columns, "column", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) < 2 || *account == "" {
		return a.usage("import-saas")
	}
	vendor, specs := rest[0], rest[1:]
	if !slices.Contains(tenant.SaaSVendors, vendor) {
		return a.usage("import-saas")
	}
	if vendor != saas.Microsoft && vendor != saas.Google {
		a.say("import-saas %s: this build reads microsoft and google exports only", term(vendor))
		return exitUsage
	}
	var exported time.Time
	if *at != "" {
		if exported, err = parseExportTime(*at); err != nil {
			a.say("--exported-at wants a date (2026-01-31) or an RFC 3339 time")
			return exitUsage
		}
	}
	if len(specs) > saas.MaxFiles {
		a.say("refused: %d files; the limit is %d", len(specs), saas.MaxFiles)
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
	if !set.OwnsSaaSAccount(vendor, *account) {
		a.say("%s:%s is not in saas_accounts of this tenant; add it to tenant.toml first", term(vendor), term(*account))
		return exitRefused
	}
	files, code := a.exportFiles(vendor, specs)
	if code != exitOK {
		return code
	}
	now := a.clock.Now()
	imp, notices, err := saas.Read(files, saas.Options{Tenant: t.Slug, Vendor: vendor, Account: *account,
		ExportedAt: exported, Now: now, Partial: *partial, Columns: columns})
	if err != nil {
		return a.saasRefused(err)
	}
	stored, code := a.storedSaaS(t)
	if code != exitOK {
		return code
	}
	for _, s := range stored {
		o := s.Imp
		if o.Vendor == vendor && o.Account == *account && imp.ExportedAt.Before(o.ExportedAt) {
			a.say("refused: this export is from %s, older than the import already stored (%s); an older export would put back what was removed since",
				imp.ExportedAt.Format(time.RFC3339), o.ExportedAt.Format(time.RFC3339))
			return exitRefused
		}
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
	gz, redacted, err := saas.Encode(imp, eng, key)
	if err != nil {
		return a.saasRefused(err)
	}
	name := imp.FileName()
	if err := t.StoreSaaS(name, gz); err != nil {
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
	fmt.Fprintf(a.stdout, "saas %s:%s: stored %s (%d file(s), %d row(s), %s, %d value(s) redacted)\n",
		term(vendor), term(*account), name, len(imp.Files), rows, kind, redacted)
	return exitOK
}

func (a *app) saasRefused(err error) int {
	var re *saas.RefusedError
	if errors.As(err, &re) {
		what := "import-saas"
		if re.File != "" {
			what = re.File
		}
		line := ""
		if re.Line > 0 {
			line = fmt.Sprintf(" (line %d)", re.Line)
		}
		a.say("%s: refused: %s%s", term(what), term(re.Reason), line)
		return exitRefused
	}
	return a.internal(err)
}

func parseExportTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t, err = time.Parse("2006-01-02", s)
	}
	if err == nil && t.Year() < 2000 {
		err = errors.New("too early")
	}
	return t, err
}

// exportFiles reads each KIND=FILE once. A file that is not a regular file, or
// that is larger than the limit, is passed on cut at the limit so the reader
// refuses it with its own count.
func (a *app) exportFiles(vendor string, specs []string) ([]saas.File, int) {
	var out []saas.File
	total := 0
	for _, spec := range specs {
		kind, path, ok := strings.Cut(spec, "=")
		if !ok || path == "" {
			return nil, a.usage("import-saas")
		}
		if v, known := saas.VendorOf(saas.Kind(kind)); !known || v != vendor {
			a.say("%s: not an export kind of %s", term(kind), term(vendor))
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
		data, err := io.ReadAll(io.LimitReader(f, saas.MaxFileBytes+1))
		f.Close()
		if err != nil {
			return nil, a.fail(path, err)
		}
		if total += len(data); total > saas.MaxSetBytes {
			a.say("refused: the files together are over %d bytes", saas.MaxSetBytes)
			return nil, exitRefused
		}
		out = append(out, saas.File{Name: filepath.Base(path), Kind: saas.Kind(kind), Data: data, ModTime: fi.ModTime()})
	}
	return out, exitOK
}

// storedSaaS reads the stored imports of the tenant and keeps, for each
// account, the newest and the newest complete one, so that a long history is
// not held in memory. The result is oldest export first. One that cannot be
// read is reported and left out; the exit code says so.
func (a *app) storedSaaS(t *tenant.Tenant) ([]ingest.SaaSImport, int) {
	root, err := t.Sub("saas")
	if err != nil {
		return nil, a.fail("saas", err)
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, a.fail("saas", err)
	}
	newest, complete := map[string]ingest.SaaSImport{}, map[string]ingest.SaaSImport{}
	worst := exitOK
	for _, e := range entries {
		name := e.Name()
		if !tenant.ValidSaaSName(name) {
			continue
		}
		gz, err := t.ReadFile("saas/"+name, saas.MaxStoredBytes)
		if err != nil {
			worst = max(worst, a.fail(name, err))
			continue
		}
		sum := sha256.Sum256(gz)
		imp, err := saas.Decode(gz)
		switch {
		case err != nil:
			a.say("%s: refused: %s", term(name), term(err.Error()))
			worst = max(worst, exitRefused)
		case imp.FileName() != name:
			a.say("%s: refused: the name does not match what the file holds", term(name))
			worst = max(worst, exitRefused)
		default:
			s := ingest.SaaSImport{Name: name, SHA256: hex.EncodeToString(sum[:]), Imp: imp}
			k := imp.Vendor + ":" + imp.Account
			if newer(s, newest[k]) {
				newest[k] = s
			}
			if !imp.Partial && newer(s, complete[k]) {
				complete[k] = s
			}
		}
	}
	var out []ingest.SaaSImport
	for _, m := range []map[string]ingest.SaaSImport{newest, complete} {
		for _, s := range m {
			if !slices.ContainsFunc(out, func(o ingest.SaaSImport) bool { return o.Name == s.Name }) {
				out = append(out, s)
			}
		}
	}
	slices.SortStableFunc(out, func(x, y ingest.SaaSImport) int {
		if c := x.Imp.ExportedAt.Compare(y.Imp.ExportedAt); c != 0 {
			return c
		}
		return strings.Compare(x.Name, y.Name)
	})
	return out, worst
}

// newer reports whether s was exported after o; an empty o is older than any.
func newer(s, o ingest.SaaSImport) bool {
	if o.Imp == nil {
		return true
	}
	if c := s.Imp.ExportedAt.Compare(o.Imp.ExportedAt); c != 0 {
		return c > 0
	}
	return s.Name > o.Name
}
