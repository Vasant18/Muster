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
	"github.com/Vasant18/muster/internal/lowcode"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/tenant"
	"github.com/Vasant18/muster/internal/walk"
)

// lowcodeCmd reads the export files of one low-code platform account into a
// stored import. The files are read once and not kept: the import holds only
// the fields Muster uses, after redaction. Nothing in a file is run or fetched.
func (a *app) lowcodeCmd(args []string) int {
	flags := flag.NewFlagSet("import-lowcode", flag.ContinueOnError)
	slug := flags.String("tenant", "", "")
	account := flags.String("account", "", "")
	at := flags.String("exported-at", "", "")
	partial := flags.Bool("partial", false, "")
	complete := flags.Bool("complete", false, "")
	columns := columnFlags{}
	flags.Var(columns, "column", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) < 2 || *account == "" {
		return a.usage("import-lowcode")
	}
	platform, specs := rest[0], rest[1:]
	if !slices.Contains(tenant.LowCodePlatforms, platform) {
		return a.usage("import-lowcode")
	}
	var exported time.Time
	if *at != "" {
		if exported, err = parseExportTime(*at); err != nil {
			a.say("--exported-at wants a date (2026-01-31) or an RFC 3339 time")
			return exitUsage
		}
	}
	if len(specs) > lowcode.MaxFiles {
		a.say("refused: too-large: %d files; the limit is %d (export one file for all workflows)", len(specs), lowcode.MaxFiles)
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
	if !set.OwnsLowCodeAccount(platform, *account) {
		a.say("%s:%s is not in lowcode_accounts of this tenant; add it to tenant.toml first", term(platform), term(*account))
		return exitRefused
	}
	files, code := a.lowcodeFiles(platform, specs)
	if code != exitOK {
		return code
	}
	now := a.clock.Now()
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
	imp, notices, err := lowcode.Read(files, lowcode.Options{Tenant: t.Slug, Platform: platform, Account: *account, ExportedAt: exported,
		Now: now, Partial: *partial, Complete: *complete, Columns: columns, Engine: eng, Key: key})
	if err != nil {
		return a.lowcodeRefused(err)
	}
	stored, code := a.storedLowCode(t)
	if code != exitOK {
		return code
	}
	for _, s := range stored {
		o := s.Imp
		if o.Platform == platform && o.Account == *account && imp.ExportedAt.Before(o.ExportedAt) {
			a.say("refused: older-than-imported: this export is from %s, older than the import already stored (%s); an older export would put back what was removed since",
				imp.ExportedAt.Format(time.RFC3339), o.ExportedAt.Format(time.RFC3339))
			return exitRefused
		}
	}
	gz, redacted, err := lowcode.Encode(imp, eng, key)
	if err != nil {
		return a.lowcodeRefused(err)
	}
	name := imp.FileName()
	if err := t.StoreLowCode(name, gz); err != nil {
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
	fmt.Fprintf(a.stdout, "lowcode %s:%s: stored %s (%d file(s), %d row(s), %s, %d value(s) redacted)\n",
		term(platform), term(*account), name, len(imp.Files), rows, kind, redacted)
	return exitOK
}

func (a *app) lowcodeRefused(err error) int {
	var re *lowcode.RefusedError
	if errors.As(err, &re) {
		what := "import-lowcode"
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

// lowcodeFiles reads each KIND=PATH once. A file that is not a regular file is
// refused before it is opened, and one over the limit is passed on cut at the
// limit so the reader refuses it with its own count. The metadata folder is
// read through a walker that never follows a link.
func (a *app) lowcodeFiles(platform string, specs []string) ([]lowcode.File, int) {
	var out []lowcode.File
	total := 0
	for _, spec := range specs {
		kind, path, ok := strings.Cut(spec, "=")
		if !ok || path == "" {
			return nil, a.usage("import-lowcode")
		}
		if p, known := lowcode.PlatformOf(lowcode.Kind(kind)); !known || p != platform {
			a.say("%s: not an export kind of %s", term(kind), term(platform))
			return nil, exitUsage
		}
		if lowcode.Kind(kind) == lowcode.AgentforceMetadata {
			f, code := a.metadataFolder(path)
			if code != exitOK {
				return nil, code
			}
			out = append(out, f)
			continue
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
		data, err := io.ReadAll(io.LimitReader(f, lowcode.MaxFileBytes+1))
		f.Close()
		if err != nil {
			return nil, a.fail(path, err)
		}
		if total += len(data); total > lowcode.MaxSetBytes {
			a.say("refused: too-large: the files together are over %d bytes", lowcode.MaxSetBytes)
			return nil, exitRefused
		}
		out = append(out, lowcode.File{Name: filepath.Base(path), Kind: lowcode.Kind(kind), Data: data, ModTime: fi.ModTime()})
	}
	return out, exitOK
}

// metadataFolder reads the files with a read suffix below a folder. Only those
// are opened. A link, or a file that cannot be opened, is counted and makes the
// folder partial: a link must not hide an agent. Any other file is counted.
func (a *app) metadataFolder(dir string) (lowcode.File, int) {
	name := filepath.Base(dir)
	w, err := walk.Open(dir, walk.Limits{MaxFile: lowcode.MaxMemberBytes, MaxEntries: lowcode.MaxMembers, MaxDepth: lowcode.MaxMetaDepth, MaxPath: 1024}, -1)
	if err != nil {
		a.say("%s: refused: unsafe-path: not a folder, or not one that can be opened", term(name))
		return lowcode.File{}, exitRefused
	}
	defer w.Close()
	f := lowcode.File{Name: name, Kind: lowcode.AgentforceMetadata}
	total := 0
	refuse := func(format string, args ...any) error {
		a.say("%s: refused: "+format, append([]any{term(name)}, args...)...)
		return errRefusedFolder
	}
	err = w.Walk(".", func(e walk.Entry) error {
		switch e.Type {
		case walk.TypeDir:
			return nil
		case walk.TypeLink:
			f.Linked++
			return nil
		}
		if _, ok := lowcode.MetaSuffix(filepath.Base(e.Path)); !ok {
			f.Ignored++
			return nil
		}
		if e.Type != walk.TypeRegular {
			f.Linked++
			return nil
		}
		if len(f.Members) >= lowcode.MaxMembers {
			return refuse("too-large: more than %d metadata files; the limit is %d", lowcode.MaxMembers, lowcode.MaxMembers)
		}
		if e.Size > lowcode.MaxMemberBytes {
			return refuse("too-large: one metadata file is %d bytes; the limit is %d", e.Size, lowcode.MaxMemberBytes)
		}
		if total += int(e.Size); total > lowcode.MaxMetaBytes {
			return refuse("too-large: the metadata files are over %d bytes in all", lowcode.MaxMetaBytes)
		}
		data, _, err := w.ReadFile(e.Path, lowcode.MaxMemberBytes)
		if err != nil {
			f.Linked++
			return nil
		}
		f.Members = append(f.Members, lowcode.Member{Path: e.Path, Data: data})
		if f.ModTime.IsZero() || e.MTime.Before(f.ModTime) {
			f.ModTime = e.MTime
		}
		return nil
	})
	if errors.Is(err, errRefusedFolder) {
		return lowcode.File{}, exitRefused
	}
	if err != nil {
		a.say("%s: refused: unsafe-path: the folder cannot be read", term(name))
		return lowcode.File{}, exitRefused
	}
	for _, n := range w.Notes() {
		switch n.Reason {
		case walk.ReasonTooMany, walk.ReasonTooDeep, walk.ReasonPathTooLong:
			a.say("%s: refused: too-large: the folder is over a limit (%s); the limits are %d files and %d folder levels", term(name), term(n.Reason), lowcode.MaxMembers, lowcode.MaxMetaDepth)
			return lowcode.File{}, exitRefused
		case walk.ReasonLink, walk.ReasonNotRegular, walk.ReasonUnreadable, walk.ReasonChanged, walk.ReasonBadPath:
			f.Linked++
		}
	}
	if f.ModTime.IsZero() {
		if fi, err := os.Stat(dir); err == nil {
			f.ModTime = fi.ModTime()
		}
	}
	return f, exitOK
}

var errRefusedFolder = errors.New("folder refused")

// storedLowCode reads the stored imports of the tenant and keeps, for each
// account, the newest and the newest complete one, so that a long history is
// not held in memory. The result is oldest export first. One that cannot be
// read is reported and left out; the exit code says so.
func (a *app) storedLowCode(t *tenant.Tenant) ([]ingest.LowCodeImport, int) {
	root, err := t.Sub("lowcode")
	if err != nil {
		return nil, a.fail("lowcode", err)
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, a.fail("lowcode", err)
	}
	newest, complete := map[string]ingest.LowCodeImport{}, map[string]ingest.LowCodeImport{}
	worst := exitOK
	for _, e := range entries {
		name := e.Name()
		if !tenant.ValidLowCodeName(name) {
			continue
		}
		gz, err := t.ReadFile("lowcode/"+name, lowcode.MaxStoredBytes)
		if err != nil {
			worst = max(worst, a.fail(name, err))
			continue
		}
		sum := sha256.Sum256(gz)
		imp, err := lowcode.Decode(gz)
		switch {
		case err != nil:
			a.say("%s: refused: %s", term(name), term(err.Error()))
			worst = max(worst, exitRefused)
		case imp.FileName() != name:
			a.say("%s: refused: the name does not match what the file holds", term(name))
			worst = max(worst, exitRefused)
		default:
			s := ingest.LowCodeImport{Name: name, SHA256: hex.EncodeToString(sum[:]), Imp: imp}
			k := imp.Platform + ":" + imp.Account
			if newerLowCode(s, newest[k]) {
				newest[k] = s
			}
			if !imp.Partial && newerLowCode(s, complete[k]) {
				complete[k] = s
			}
		}
	}
	var out []ingest.LowCodeImport
	for _, m := range []map[string]ingest.LowCodeImport{newest, complete} {
		for _, s := range m {
			if !slices.ContainsFunc(out, func(o ingest.LowCodeImport) bool { return o.Name == s.Name }) {
				out = append(out, s)
			}
		}
	}
	slices.SortStableFunc(out, func(x, y ingest.LowCodeImport) int {
		if c := x.Imp.ExportedAt.Compare(y.Imp.ExportedAt); c != 0 {
			return c
		}
		return strings.Compare(x.Name, y.Name)
	})
	return out, worst
}

// newerLowCode reports whether s was exported after o; an empty o is older than any.
func newerLowCode(s, o ingest.LowCodeImport) bool {
	if o.Imp == nil {
		return true
	}
	if c := s.Imp.ExportedAt.Compare(o.Imp.ExportedAt); c != 0 {
		return c > 0
	}
	return s.Name > o.Name
}
