package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/procs"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/redact/scrub"
	"github.com/Vasant18/muster/internal/tenant"
)

// importBundles verifies each bundle, checks its tenant and key, runs the
// structural pass over every file and stores the result in the tenant. A
// secret the pass finds is replaced in the stored copy and reported as
// MS-903; the stored bundle then records the replacements in its manifest and
// notes, so census raises the finding from the stored copy alone.
func (a *app) importBundles(args []string) int {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	slug := fs.String("tenant", "", "")
	paths, err := parseArgs(fs, args)
	if err != nil || len(paths) == 0 {
		return a.usage("import")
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
	return a.importMany(t, paths)
}

// importMany imports each bundle and returns the worst exit code.
func (a *app) importMany(t *tenant.Tenant, paths []string) int {
	eng, err := redact.Default()
	if err != nil {
		return a.internal(err)
	}
	al, err := catalog.AllowlistRules()
	if err != nil {
		return a.internal(err)
	}
	formats := kindFormats(al)
	worst := exitOK
	for _, p := range paths {
		if c := a.importOne(t, eng, formats, p); c > worst {
			worst = c
		}
	}
	return worst
}

func (a *app) importOne(t *tenant.Tenant, eng *redact.Engine, formats map[string]string, p string) int {
	name := filepath.Base(p)
	b, checked, err := bundle.ReadFile(p, bundle.DefaultLimits())
	if err != nil {
		return a.fail(name, err)
	}
	if !checked {
		a.say("%s: no .sha256 beside it; compare the digest %s with the one the sender gave", term(name), b.SHA256)
	}
	m := b.Manifest
	if m.BundleKind == "repo" {
		a.say("%s: refused: a repo bundle is written into the tenant by muster repo", term(name))
		return exitRefused
	}
	if !bundle.ValidName(name) || !strings.HasPrefix(name, m.Tenant+"-") {
		a.say("%s: refused: bad-name", term(name))
		return exitRefused
	}
	at, _ := time.Parse(time.RFC3339, m.CollectedAt)
	acc, err := t.AcceptBundle(m.Tenant, m.CollectionKeyID, at)
	if err != nil {
		return a.fail(name, err)
	}
	if acc.Note != nil {
		a.say("%s: %s", term(name), term(acc.Note.Message.Raw()))
	}
	var k redact.Key
	if acc.Key != nil {
		k, err = redact.NewKey(acc.Key)
	} else {
		k, err = redact.NewBundleSalt(rand.Reader)
	}
	if err != nil {
		return a.internal(err)
	}
	files := make([][]byte, len(b.Files))
	man := m
	man.Files = append([]bundle.File(nil), m.Files...)
	var found []model.Note
	dropped := false
	for i, f := range m.Files {
		out := scrub.Structural(eng, b.Files[i], formatOf(formats, f.Kind, f.Path.Raw()), k, parse.Limits{MaxBytes: maxCollectFile, Clock: a.clock})
		if out.Drop != "" {
			// A secret that cannot be located must not be stored: the
			// file's content is replaced by nothing and the reason kept.
			files[i] = []byte{}
			man.Skipped = append(man.Skipped, bundle.Skipped{Path: f.Path, Reason: model.T("dropped at import: " + out.Drop)})
			dropped = true
			if out.Drop != scrub.DropUnparsed {
				found = append(found, scrub.SecretNote(f.Path.Raw(), 0, 0))
			}
			continue
		}
		files[i] = out.Text
		if out.Structural > 0 {
			r := bundle.Redactions{}
			if f.Redactions != nil {
				r = *f.Redactions
			}
			r.Structural += out.Structural
			man.Files[i].Redactions = &r
			found = append(found, scrub.SecretNote(f.Path.Raw(), scrub.FirstChangedLine(b.Files[i], out.Text), out.Structural))
		}
	}
	tgz, sum := []byte(nil), b.SHA256
	if dropped || len(found) > 0 {
		notes := b.Notes.Raw()
		notes += "imported from a bundle with sha256 " + b.SHA256 + "\n"
		for _, n := range found {
			notes += ingest.SecretLine(n)
			a.say("%s critical: a secret reached this bundle and is redacted in the stored copy: %s line %d", n.Rule, term(n.Path.Raw()), n.Line)
		}
		var buf bytes.Buffer
		if sum, err = bundle.Write(&buf, man, []byte(notes), files); err != nil {
			// What the sender put in it decides this, so it is no bug of ours.
			return a.fail(name, refuse("cannot-store-redacted"))
		}
		tgz = buf.Bytes()
	} else {
		if tgz, err = readAll(p); err != nil {
			return a.fail(name, err)
		}
		if d := sha256.Sum256(tgz); hex.EncodeToString(d[:]) != sum {
			return a.fail(name, refuse("changed"))
		}
	}
	host := model.HostID(m.Tenant, hostLocator(acc.Key, m.Host))
	if err := t.StoreBundle(host, name, tgz, sum); err != nil {
		if errors.Is(err, fs.ErrExist) || errors.Is(err, tenant.ErrExists) {
			a.say("%s: already imported", term(name))
			return exitOK
		}
		return a.fail(name, err)
	}
	fmt.Fprintf(a.stdout, "imported %s host %s sha256 %s\n", term(name), host, sum)
	return exitOK
}

// hostLocator keys the host by its machine id, or by its name when it has
// none.
func hostLocator(key []byte, h bundle.Host) string {
	if h.MachineIDPresent && !h.MachineID.IsZero() {
		return model.HostLocator(key, h.MachineID.Raw(), false)
	}
	return model.HostLocator(key, h.Hostname.Raw(), true)
}

// readAll reads the bundle's bytes again to store them exactly; the caller
// compares their digest with the one already verified, so a file changed in
// between is refused.
func readAll(p string) ([]byte, error) {
	lfi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, refuse("not-regular")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if ofi, err := f.Stat(); err != nil || !os.SameFile(lfi, ofi) {
		return nil, refuse("changed")
	}
	max := bundle.DefaultLimits().MaxTotal
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, refuse("too-large")
	}
	return b, nil
}

// kindFormats maps each file kind to the format its allowlist entries name;
// a kind with more than one format maps to "".
func kindFormats(al *catalog.Allowlist) map[string]string {
	m := map[string]string{}
	for _, e := range al.Entries {
		if e.Credential {
			continue
		}
		if f, ok := m[e.Kind]; ok && f != e.Format {
			m[e.Kind] = ""
			continue
		}
		m[e.Kind] = e.Format
	}
	return m
}

// formatOf picks the parser for a stored file: by its kind, else by its
// name's extension.
func formatOf(formats map[string]string, kind, name string) string {
	if f := formats[kind]; f != "" {
		return f
	}
	if kind == procs.Kind {
		return "process-list"
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".json", ".jsonc", ".json5":
		return "json5"
	case ".toml":
		return "toml"
	case ".yml", ".yaml":
		return "yaml"
	case ".plist":
		return "plist"
	case ".service":
		return "systemd"
	case ".env":
		return "env"
	case ".md":
		return "front-matter"
	}
	return "text"
}
