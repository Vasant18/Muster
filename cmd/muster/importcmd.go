package main

import (
	"bytes"
	"cmp"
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
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/procs"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/redact/scrub"
	"github.com/Vasant18/muster/internal/seal"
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
	req, code := a.signingRequired(t)
	if code != exitOK {
		return code
	}
	if req {
		paths = byCollectionTime(paths)
	}
	worst := exitOK
	for _, p := range paths {
		if c := a.importOne(t, eng, formats, p, req); c > worst {
			worst = c
		}
	}
	return worst
}

// signingRequired reads the tenant's require_signed_bundles. A setting that is
// unclear counts as true, and settings that cannot be read stop the import:
// neither ever lets an unsigned bundle in.
func (a *app) signingRequired(t *tenant.Tenant) (bool, int) {
	req, odd, err := t.RequiresSignedBundles(toml.Unmarshal)
	if err != nil {
		return false, a.fail("tenant.toml", err)
	}
	if odd {
		a.say("require_signed_bundles is not a plain true or false above the first table: read as true")
	}
	return req, exitOK
}

var nameTime = regexp.MustCompile(`-([0-9]{8}T[0-9]{6}Z)\.muster\.`)

// byCollectionTime orders paths by the time in each file name, so the order
// on the command line never decides which of two bundles of a host is the
// older. Names with no time come last, in name order.
func byCollectionTime(paths []string) []string {
	key := func(p string) string {
		if m := nameTime.FindStringSubmatch(filepath.Base(p)); m != nil {
			return m[1]
		}
		return "~"
	}
	out := slices.Clone(paths)
	slices.SortStableFunc(out, func(x, y string) int {
		return cmp.Or(cmp.Compare(key(x), key(y)), cmp.Compare(filepath.Base(x), filepath.Base(y)), cmp.Compare(x, y))
	})
	return out
}

// importOne imports the bundle at p. req is the tenant's requirement that a
// bundle be signed; a sealed bundle is checked whether or not it is set.
func (a *app) importOne(t *tenant.Tenant, eng *redact.Engine, formats map[string]string, p string, req bool) int {
	name := filepath.Base(p)
	head, err := bundle.PeekFile(p, len(seal.Magic))
	if err != nil {
		return a.fail(name, err)
	}
	max := bundle.DefaultLimits().MaxTotal
	if seal.IsSealed(head) {
		max = seal.FileLimit(seal.MaxPlain)
	}
	data, err := bundle.ReadFileBytes(p, max)
	if err != nil {
		return a.fail(name, err)
	}
	sealed := seal.IsSealed(data)
	if !sealed && int64(len(data)) > bundle.DefaultLimits().MaxTotal {
		return a.fail(name, refuse("total-size"))
	}
	var b *bundle.Bundle
	var by *seal.Header
	stored := data // the bundle's own bytes: the file, or what was sealed
	switch {
	case sealed:
		if b, by, stored, err = a.openSealed(t, name, p, data); err != nil {
			return a.fail(name, err)
		}
	case strings.HasSuffix(name, ".muster.sealed"):
		return a.fail(name, &seal.RefusedError{Reason: seal.ReasonMalformed})
	case req:
		a.say("%s: refused: unsigned (this tenant requires signed bundles: require_signed_bundles)", term(name))
		return exitRefused
	default:
		if b, err = bundle.Read(bytes.NewReader(data), bundle.DefaultLimits()); err != nil {
			return a.fail(name, err)
		}
		checked, err := bundle.CheckSidecar(p, b.SHA256)
		if err != nil {
			return a.fail(name, err)
		}
		if !checked {
			a.say("%s: no .sha256 beside it; compare the digest %s with the one the sender gave", term(name), b.SHA256)
		}
	}
	m := b.Manifest
	if m.BundleKind == "repo" {
		a.say("%s: refused: a repo bundle is written into the tenant by muster repo", term(name))
		return exitRefused
	}
	at, _ := time.Parse(time.RFC3339, m.CollectedAt)
	storeName := name
	if by != nil {
		// What was signed names the file: a sealed bundle under another name is
		// not stored as the bundle it is.
		if !bundle.ValidSealedName(name) || !strings.HasPrefix(name, m.Tenant+"-") {
			a.say("%s: refused: bad-name", term(name))
			return exitRefused
		}
		if bundle.SealedName(bundle.Name(m.Tenant, m.Host.Hostname.Raw(), at)) != name {
			a.say("%s: refused: name-mismatch", term(name))
			return exitRefused
		}
		storeName = bundle.PlainName(name)
		switch {
		case by.SealedAt < at.Unix():
			a.say("%s: refused: bad-time (sealed before it was collected)", term(name))
			return exitRefused
		case time.Unix(by.SealedAt, 0).After(a.clock.Now().Add(census.MaxClockSkew)):
			a.say("%s: refused: from-the-future (sealed more than a day after this machine's clock)", term(name))
			return exitRefused
		}
	}
	if !bundle.ValidName(storeName) || !strings.HasPrefix(storeName, m.Tenant+"-") {
		a.say("%s: refused: bad-name", term(name))
		return exitRefused
	}
	acc, err := t.AcceptBundle(m.Tenant, m.CollectionKeyID, at)
	if err != nil {
		return a.fail(name, err)
	}
	if acc.Note != nil {
		a.say("%s: %s", term(name), term(acc.Note.Message.Raw()))
	}
	host := model.HostID(m.Tenant, hostLocator(acc.Key, m.Host))
	if by != nil && req {
		last, err := t.SignedLatest(host)
		if err != nil {
			return a.fail(name, err)
		}
		if at.Before(last) {
			if t.HoldsBundle(host, storeName) {
				a.say("%s: already imported", term(name))
				return exitOK
			}
			a.say("%s: refused: replayed (an older bundle than one already imported for this host)", term(name))
			return exitRefused
		}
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
	var found []secretAt
	dropped := false
	for i, f := range m.Files {
		out := scrub.Structural(eng, b.Files[i], formatOf(formats, f.Kind, f.Path.Raw()), k, parse.Limits{MaxBytes: maxCollectFile, Clock: a.clock})
		// A bundle cannot hold what redaction made too long.
		if out.Drop == "" && len(out.Text) > maxMemberBytes {
			out.Drop = "too-large"
		}
		if out.Drop != "" {
			// A secret that cannot be located must not be stored: the
			// file's content is replaced by nothing and the reason kept.
			files[i] = []byte{}
			man.Skipped = append(man.Skipped, bundle.Skipped{Path: f.Path, Reason: model.T("dropped at import: " + out.Drop)})
			dropped = true
			if out.Drop != scrub.DropUnparsed {
				found = append(found, secretAt{i + 1, scrub.SecretNote(f.Path.Raw(), 0, 0)})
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
			found = append(found, secretAt{i + 1, scrub.SecretNote(f.Path.Raw(), scrub.FirstChangedLine(b.Files[i], out.Text), out.Structural)})
		}
	}
	tgz, sum := []byte(nil), b.SHA256
	if dropped || len(found) > 0 {
		for _, n := range found {
			a.say("%s critical: a secret reached this bundle and is redacted in the stored copy: %s line %d", n.Rule, term(n.Path.Raw()), n.Line)
		}
		notes := importedNotes(b.Notes.Raw(), b.SHA256, found)
		var buf bytes.Buffer
		if sum, err = bundle.WriteReadable(&buf, man, []byte(notes), files); err != nil {
			// What the sender put in it decides this, so it is no bug of ours.
			return a.fail(name, refuse("cannot-store-redacted"))
		}
		tgz = buf.Bytes()
	} else {
		tgz = stored
	}
	signedBy := ""
	if by != nil {
		if code := a.markSigned(t, host, at, req, sum); code != exitOK {
			return code
		}
		signedBy = " signed by " + by.Signer.String()
	}
	if err := t.StoreBundle(host, storeName, tgz, sum); err != nil {
		if errors.Is(err, fs.ErrExist) || errors.Is(err, tenant.ErrExists) {
			a.say("%s: already imported", term(name))
			return exitOK
		}
		return a.fail(name, err)
	}
	fmt.Fprintf(a.stdout, "imported %s host %s sha256 %s%s\n", term(name), host, sum, signedBy)
	return exitOK
}

// openSealed checks and opens a sealed bundle and reads the bundle in it. It
// returns the header, the bundle and the bundle's bytes.
func (a *app) openSealed(t *tenant.Tenant, name, p string, data []byte) (*bundle.Bundle, *seal.Header, []byte, error) {
	d := sha256.Sum256(data)
	checked, err := bundle.CheckSidecar(p, hex.EncodeToString(d[:]))
	if err != nil {
		return nil, nil, nil, err
	}
	if !checked {
		a.say("%s: no .sha256 beside it; compare the digest %s with the one the sender gave", term(name), hex.EncodeToString(d[:]))
	}
	plain, h, err := seal.Open(data, t.SealTrust())
	if err != nil {
		return nil, nil, nil, err
	}
	b, err := bundle.Read(bytes.NewReader(plain), bundle.DefaultLimits())
	if err != nil {
		return nil, nil, nil, err
	}
	return b, h, plain, nil
}

// markSigned records that a signed bundle of the host collected at that time
// was accepted. When signing is not required a mark that cannot be written
// is only reported; it will stop the requirement from being turned on.
func (a *app) markSigned(t *tenant.Tenant, host model.ID, at time.Time, req bool, sum string) int {
	err := t.NoteSigned(host, at, sum)
	switch {
	case err == nil:
		return exitOK
	case req:
		return a.fail("signed-latest", err)
	}
	a.say("signed-latest: not updated (%s)", term(reasonOf(err)))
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

// maxImportLines bounds the lines import adds to notes.txt for what it found.
// Past it a file is named by its number: the most files a bundle may hold fit.
var maxImportLines = 4 << 20

// secretAt is a secret in the file of a bundle with this number.
type secretAt struct {
	file int
	model.Note
}

// importedNotes is the sender's notes and what import adds to them, within what
// a bundle member may hold: the sender's are cut to make room, never import's.
func importedNotes(sent, sum string, found []secretAt) string {
	var lines strings.Builder
	lines.WriteString("imported from a bundle with sha256 " + sum + "\n")
	for i, n := range found {
		line := ingest.SecretLine(n.Note)
		if lines.Len()+len(line)+ingest.MaxNumberedLine*(len(found)-i-1) > maxImportLines {
			line = ingest.NumberedSecretLine(n.file, n.Line)
		}
		lines.WriteString(line)
	}
	added := lines.String()
	if sent != "" && !strings.HasSuffix(sent, "\n") {
		sent += "\n"
	}
	// The remark about the cut needs the room left aside here.
	room := int(bundle.DefaultLimits().MaxMember) - len(added) - 100
	said := strings.SplitAfter(sent, "\n")
	keep := make([]bool, len(said))
	left := 0
	// What the collector remarked comes before its list of skipped files.
	for _, remarks := range []bool{true, false} {
		for i, l := range said {
			if (strings.HasPrefix(l, "note ") || strings.HasPrefix(l, "MS-903 ")) != remarks || l == "" {
				continue
			}
			if keep[i] = len(l) <= room; keep[i] {
				room -= len(l)
			} else {
				left++
			}
		}
	}
	var out strings.Builder
	for i, l := range said {
		if keep[i] {
			out.WriteString(l)
		}
	}
	if left > 0 {
		fmt.Fprintf(&out, "note too-many lines for notes.txt: %d are not listed\n", left)
	}
	out.WriteString(added)
	return out.String()
}
