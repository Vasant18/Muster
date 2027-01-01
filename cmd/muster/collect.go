package main

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/json/jsontext"
	"encoding/json/v2"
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
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/claudecode"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/redact/scrub"
	"github.com/Vasant18/muster/internal/tenant"
	"github.com/Vasant18/muster/internal/walk"
)

// Variables so that a test can reach them with few files.
var (
	maxBundleFiles   = 5000
	maxCutRules      = 5000    // rule files left out that are looked at
	maxNamedCuts     = 5000    // rule files left out that are named one by one
	maxNamedCutBytes = 3 << 19 // their paths, quoted as the manifest holds them
	maxNamedPath     = 1 << 10 // one such path, quoted
	maxNotesBytes    = 7 << 20 // notes.txt, under a bundle member's limit with room for import

	// What a bundle holds, each under the limit Read sets on it.
	maxContentBytes   = 400 << 20                             // files in all
	maxFileEntryBytes = 4 << 20                               // their manifest entries, folder names apart
	maxSkippedBytes   = 2 << 20                               // skipped and link entries
	maxMemberBytes    = int(bundle.DefaultLimits().MaxMember) // one file, once redacted
	maxShownPath      = 4096                                  // one path
)

const (
	maxProjectsPerUser = collect.MaxProjects
	maxNamedProjects   = 100
	maxGlobMatches     = 500
	maxKeyNames        = 128
	keyFileName        = "collect.key"
	// maxCollectFile is the largest file read: a bundle member's limit.
	// Tool state files such as ~/.claude.json grow past the usual 2 MiB.
	maxCollectFile = 8 << 20
)

func collectLimits() walk.Limits {
	l := walk.DefaultLimits()
	l.MaxFile = maxCollectFile
	return l
}

var kitDirName = regexp.MustCompile(`^kit-([a-z0-9-]{1,40})-[0-9]{8}T[0-9]{6}Z$`)

func (a *app) collect(args []string) int {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	keyPath := fs.String("key", "", "")
	out := fs.String("out", ".", "")
	slug := fs.String("tenant", "", "")
	list := fs.Bool("list", false, "")
	processes := fs.String("processes", "", "")
	sealTo := fs.String("seal-to", "", "")
	signKey := fs.String("sign-key", "", "")
	var homes, projects multi
	fs.Var(&homes, "home", "")
	fs.Var(&projects, "projects", "")
	if pos, err := parseArgs(fs, args); err != nil || len(pos) != 0 {
		return a.usage("collect")
	}
	al, err := catalog.AllowlistRules()
	if err != nil {
		return a.internal(err)
	}
	root := a.euid == 0
	if len(homes) == 0 {
		hs, err := a.defaultHomes(root)
		if err != nil {
			return a.fail("homes", err)
		}
		homes = hs
	}
	if *list && *processes != "" {
		return a.usage("collect")
	}
	if *list {
		for _, l := range al.ListLines(a.goos, slashAll(homes), slashAll(projects), root) {
			f := strings.Split(l, "\t")
			for i := range f {
				f[i] = term(f[i])
			}
			fmt.Fprintln(a.stdout, strings.Join(f, "\t"))
		}
		a.say("also the project files above under each project named in a home's .claude.json")
		return exitOK
	}

	var pl *processList
	if *processes != "" {
		if pl, err = readProcessList(*processes); err != nil {
			return a.fail("--processes", err)
		}
	}
	key, keyID, keyDir, code := a.collectionKey(*keyPath)
	if code != exitOK {
		return code
	}
	sealer, code := a.sealerFor(*sealTo, *signKey)
	if code != exitOK {
		return code
	}
	tslug := *slug
	if tslug == "" {
		tslug = a.getenv("MUSTER_TENANT")
	}
	if tslug == "" && keyDir != "" {
		if m := kitDirName.FindStringSubmatch(filepath.Base(keyDir)); m != nil {
			tslug = m[1]
		}
	}
	if tslug == "" {
		tslug = "local"
	}
	if !model.ValidSlug(tslug) {
		a.say("a tenant slug is 1 to 40 of a-z, 0-9 and -")
		return exitUsage
	}
	b, code := a.gatherWith(pl, tslug, al, key, keyID, homes, projects)
	if code != exitOK {
		return code
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return a.fail("--out", err)
	}
	if sealer != nil {
		if b, err = sealCollected(sealer, b, tslug, a.clock.Now()); err != nil {
			return a.fail(b.name, err)
		}
		err = bundle.SaveSealed(*out, b.name, b.data, b.sum)
	} else {
		err = bundle.Save(*out, b.name, b.data, b.sum)
	}
	if err != nil {
		return a.fail(b.name, err)
	}
	a.sayNotRead(b)
	a.say("%d files, %d skipped, %d credential files (metadata only)", b.files, b.skipped, b.creds)
	fmt.Fprintf(a.stdout, "%s\nsha256 %s\n", term(filepath.Join(*out, b.name)), b.sum)
	return exitOK
}

// collected is one host bundle and how much went into it.
type collected struct {
	name, sum             string
	data                  []byte
	files, skipped, creds int
	notRead               []bundle.Skipped
}

// sayNotRead names each file that was meant to be read and was not.
func (a *app) sayNotRead(b collected) {
	for _, s := range b.notRead {
		if !strings.HasPrefix(s.Reason.Raw(), "credential-file") {
			a.say("skipped %s: %s", term(s.Path.Raw()), term(s.Reason.Raw()))
		}
	}
}

// gather reads the homes and the projects and builds the bundle.
func (a *app) gather(tslug string, al *catalog.Allowlist, key redact.Key, keyID string,
	homes, projects []string) (collected, int) {
	return a.gatherWith(nil, tslug, al, key, keyID, homes, projects)
}

// gatherWith is gather with the operator's process list, when there is one.
func (a *app) gatherWith(pl *processList, tslug string, al *catalog.Allowlist, key redact.Key, keyID string,
	homes, projects []string) (collected, int) {
	root := a.euid == 0
	eng, err := redact.Default()
	if err != nil {
		return collected{}, a.internal(err)
	}
	c := &collector{a: a, al: al, eng: eng, key: key, at: a.clock.Now().UTC().Truncate(time.Second), seen: map[string]bool{}, read: map[string]bool{},
		known: a.knownHomes(homes), rules: map[rulePlace]*ruleCount{}}
	// Every user's and the system's own files come before any project's, so
	// that no number of projects can fill the bundle ahead of them.
	for _, h := range homes {
		c.home(h)
	}
	if root {
		c.fixed()
	}
	for _, q := range c.queued {
		c.project(q.dir, q.as)
	}
	flagged, left, bad := distinctProjects(projects)
	if bad {
		c.notes = append(c.notes, "bad-path: a project name with a line break in --projects")
	}
	if left > 0 {
		c.notes = append(c.notes, fmt.Sprintf("too-many projects in --projects: only the first %d were read; left out: %d", maxProjectsPerUser, left))
	}
	for _, p := range flagged {
		uid := a.euid
		if root {
			uid = -1
		}
		c.project(p, account{uid: uid})
	}
	for _, p := range c.leftProjects {
		c.nameProject(p)
	}
	for _, n := range c.later {
		c.nested(n.dir, n.as)
	}
	if pl != nil {
		c.addProcessList(pl)
	}
	c.ruleNotes()
	host, _ := a.hostname()
	cat, _ := catalog.Builtin()
	red, _ := catalog.RedactionRules()
	m := bundle.Manifest{
		Tenant:          tslug,
		BundleKind:      "host",
		Collector:       bundle.Collector{Kind: "binary", Version: model.T(version), Catalog: model.T(cat.Version), Redaction: model.T("textual+structural/" + red.Version)},
		CollectionKeyID: keyID,
		CollectedAt:     c.at.Format(time.RFC3339),
		Host:            bundle.Host{Hostname: model.T(host), OS: manifestOS(a.goos), Arch: model.T(a.goarch), Users: model.Texts(c.users...), RanAs: model.T(a.ranAs())},
		Limits:          bundle.ManifestLimits{MaxFile: maxCollectFile, MaxFiles: maxBundleFiles, MaxDepth: collectLimits().MaxDepth},
		Files:           c.files,
		Links:           c.links,
		Skipped:         c.skipped,
		CredentialFiles: c.creds,
	}
	if id := a.machineID(); id != "" {
		m.Host.MachineID, m.Host.MachineIDPresent = model.T(id), true
	}
	var buf bytes.Buffer
	sum, err := bundle.WriteReadable(&buf, m, c.notesText(), c.contents)
	if err != nil {
		return collected{}, a.internal(err)
	}
	return collected{name: bundle.Name(tslug, host, c.at), sum: sum, data: buf.Bytes(),
		files: len(c.files), skipped: len(c.skipped), creds: len(c.creds), notRead: c.skipped}, exitOK
}

func slashAll(dirs []string) []string {
	out := make([]string, len(dirs))
	for i, d := range dirs {
		out[i] = filepath.ToSlash(d)
	}
	return out
}

func manifestOS(goos string) string {
	switch goos {
	case "darwin", "linux", "windows":
		return goos
	}
	return "other"
}

func (a *app) ranAs() string {
	if a.euid == 0 {
		return "root"
	}
	h, err := a.userHome()
	if err != nil {
		return ""
	}
	return filepath.Base(h)
}

// machineID reads the Linux machine id; other systems need a program or the
// registry to tell it, and the host is then known by its name.
func (a *app) machineID() string {
	if a.goos != "linux" || a.fixedRoot != "" {
		return ""
	}
	w, err := walk.Open("/etc", walk.Limits{MaxFile: 256}, -1)
	if err != nil {
		return ""
	}
	defer w.Close()
	b, _, err := w.ReadFile("machine-id", 256)
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(b))
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		return ""
	}
	return id
}

// defaultHomes is the running user's home, or every user's home for a run
// as root or Administrator.
func (a *app) defaultHomes(root bool) ([]string, error) {
	if !root {
		h, err := a.userHome()
		if err != nil {
			return nil, err
		}
		return []string{h}, nil
	}
	var homes []string
	for _, b := range homeBases(a.goos) {
		ents, err := os.ReadDir(b)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.Type()&fs.ModeSymlink != 0 || !e.IsDir() || slices.Contains(notHomes, e.Name()) {
				continue
			}
			homes = append(homes, filepath.Join(b, e.Name()))
		}
	}
	return homes, nil
}

// collectionKey finds the key: --key, then the file MUSTER_COLLECT_KEY names,
// then collect.key next to the binary. Without one, a throwaway salt keeps
// fingerprints apart from every other bundle. A key is never taken from the
// command line or the environment itself, and a path that fails is not echoed,
// in case a key was put there by mistake.
func (a *app) collectionKey(flagPath string) (redact.Key, string, string, int) {
	p, from := flagPath, "--key"
	if p == "" {
		p, from = a.getenv("MUSTER_COLLECT_KEY"), "MUSTER_COLLECT_KEY"
	}
	if p == "" {
		if exe, err := a.exe(); err == nil {
			cand := filepath.Join(filepath.Dir(exe), keyFileName)
			if _, err := os.Lstat(cand); err == nil {
				p, from = cand, keyFileName+" next to muster"
			}
		}
	}
	if p == "" {
		k, err := redact.NewBundleSalt(rand.Reader)
		if err != nil {
			return redact.Key{}, "", "", a.internal(err)
		}
		a.say("no collection key: fingerprints in this bundle link only with each other")
		return k, "none", "", exitOK
	}
	raw, err := readKeyFile(p, a.goos)
	if err != nil {
		a.say("the key file named by %s cannot be used: %s", from, term(reasonOf(err)))
		return redact.Key{}, "", "", exitRefused
	}
	k, err := redact.NewKey(raw)
	if err != nil {
		a.say("the key file named by %s cannot be used: bad-key", from)
		return redact.Key{}, "", "", exitRefused
	}
	id := tenant.KeyID(raw)
	clear(raw)
	a.say("collection key %s", id)
	return k, id, filepath.Dir(p), exitOK
}

// readKeyFile reads a key file of 1 to 64 bytes. It refuses a link, anything
// but a regular file, a file group or others can read, and a file swapped
// between the lstat and the open.
func readKeyFile(p, goos string) ([]byte, error) {
	lfi, err := os.Lstat(p)
	if err != nil {
		return nil, refuse("key-unreadable")
	}
	if !lfi.Mode().IsRegular() {
		return nil, refuse("key-not-regular")
	}
	if goos != "windows" && lfi.Mode().Perm()&0o077 != 0 {
		return nil, refuse("key-readable-by-others")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, refuse("key-unreadable")
	}
	defer f.Close()
	ofi, err := f.Stat()
	if err != nil || !os.SameFile(lfi, ofi) {
		return nil, refuse("key-changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil || len(b) < 1 || len(b) > 64 {
		return nil, refuse("key-length")
	}
	return b, nil
}

// collector gathers the files of one run.
type nestedSearch struct {
	dir string
	as  account
}

// maxSiblingBytes is the run's budget for the names of skill folders.
var maxSiblingBytes = bundle.MaxSiblingBytes

type collector struct {
	siblingBytes int // spent on the names of skill folders

	leftProjects  []string
	namedProjects int
	a             *app
	al            *catalog.Allowlist
	eng           *redact.Engine
	key           redact.Key
	at            time.Time
	files         []bundle.File
	contents      [][]byte
	links         []bundle.Link
	skipped       []bundle.Skipped
	creds         []bundle.CredentialFile
	notes         []string
	users         []string
	seen          map[string]bool // projects already read
	read          map[string]bool // files already read, by the path shown
	later         []nestedSearch
	queued        []queuedProject // named by state files, read after every home
	rules         map[rulePlace]*ruleCount
	cutRules      []rulePlace   // in the order first cut
	cut           int           // rule files left out, in all places
	contentBytes  int           // spent on file contents
	entryBytes    int           // spent on file and credential entries
	skippedBytes  int           // spent on skipped and link entries
	unlisted      int           // skipped paths that are only counted
	named         int           // rule files left out that are named
	namedBytes    int           // spent on their paths
	namesFull     bool          // no room for another such path
	known         []fs.FileInfo // every user home
	full          bool
}

type queuedProject struct {
	dir string
	as  account
}

// rulePlace is what the rule file limit counts within.
type rulePlace struct{ tool, root, user, project string }

type ruleCount struct {
	kept, left int
	stopped    bool // left is the least it can be
	where      string
}

// account is whose files a project must hold, and the home whose state file
// named it, if one did.
type account struct {
	user, home string
	uid        int
	owners     []string
}

// place says where a walker is rooted, for display paths and the manifest.
type place struct {
	w       *walk.Walker
	display func(rel string) string
	user    string
	project string
	root    string // catalog.Root*
	nested  bool
}

func (c *collector) home(dir string) {
	w, uid, err := openOwned(dir, c.a.euid, collectLimits())
	if err != nil {
		c.skip("~"+filepath.Base(dir), "home-unreadable")
		return
	}
	defer w.Close()
	if c.a.euid == 0 {
		if w.Owners, err = homeOwners(w, dir); err != nil {
			c.skip("~"+filepath.Base(dir), "home-unreadable")
			return
		}
	}
	user := filepath.Base(dir)
	c.users = append(c.users, user)
	p := place{w: w, user: user, root: catalog.RootHome, display: func(rel string) string { return "~" + user + "/" + rel }}
	var projects []string
	c.entries(p, func(e catalog.AllowEntry, rel string, raw []byte) {
		if e.Kind == "claude-code/state" && rel == ".claude.json" {
			var left []string
			var bad bool
			projects, left, bad = projectsOf(raw, c.a.goos)
			c.leftProjects = append(c.leftProjects, left...)
			if bad {
				c.notes = append(c.notes, "bad-path: a project name with a line break in "+p.display(rel))
			}
			if len(left) > 0 {
				c.notes = append(c.notes, fmt.Sprintf("too-many projects in %s: only the first %d were read; left out: %d", p.display(rel), len(projects), len(left)))
			}
		}
	})
	c.walkerNotes(p)
	for _, pr := range projects {
		c.queued = append(c.queued, queuedProject{pr, account{user: user, home: dir, uid: uid, owners: w.Owners}})
	}
}

// nameCut names a rule file left out while there is room; after that the rest
// are only counted, as is a path too long to repeat.
func (c *collector) nameCut(shown string) {
	quoted, _ := jsontext.AppendQuote(nil, shown)
	if c.namesFull || len(quoted) > maxNamedPath {
		return
	}
	if c.named == maxNamedCuts || c.namedBytes+len(quoted)+1 > maxNamedCutBytes {
		c.namesFull = true
		return
	}
	c.named++
	c.namedBytes += len(quoted) + 1
	c.skip(shown, instructions.SkipReason)
}

// distinctProjects is the first maxProjectsPerUser different directories of
// those given, and how many more there were; bad says that one with a line
// break was refused.
func distinctProjects(dirs []string) (keep []string, left int, bad bool) {
	seen := map[string]bool{}
	for _, d := range dirs {
		k := filepath.Clean(d)
		if hasLineBreak(d) {
			bad = true
			continue
		}
		if d == "" || seen[k] {
			continue
		}
		seen[k] = true
		if len(keep) == maxProjectsPerUser {
			left++
			continue
		}
		keep = append(keep, d)
	}
	return keep, left, bad
}

func hasLineBreak(s string) bool { return strings.ContainsAny(s, "\n\r") }

// ruleNotes counts the rule files left out, ahead of the other notes so that a
// census that lists only so many notes keeps these.
func (c *collector) ruleNotes() {
	var notes []string
	left := 0
	for _, at := range c.cutRules {
		n := c.rules[at]
		left += n.left
		least := ""
		if n.stopped {
			least = "at least "
		}
		notes = append(notes, fmt.Sprintf("too-many rule or instruction files of %s under %s: only the first %d were read; left out: %s%d",
			at.tool, n.where, instructions.MaxPerProject, least, n.left))
	}
	if left > c.named {
		notes = append(notes, fmt.Sprintf("too-many rule or instruction files were left out to name: only %d of them are named", c.named))
	}
	if c.unlisted > 0 {
		notes = append(notes, fmt.Sprintf("too-many skipped paths to list: %d more are counted here and not listed", c.unlisted))
	}
	c.notes = append(notes, c.notes...)
}

// isHome says that dir is some user's home, however it is spelled.
func (c *collector) isHome(dir string) bool {
	fi, err := os.Stat(dir)
	return err == nil && slices.ContainsFunc(c.known, func(h fs.FileInfo) bool { return os.SameFile(fi, h) })
}

// openOwned opens a walker on a directory. As an ordinary user it expects the
// user's own files; as root it expects the owner of the home directory.
func openOwned(dir string, euid int, lim walk.Limits) (*walk.Walker, int, error) {
	uid := euid
	if euid == 0 {
		w, err := walk.Open(dir, lim, -1)
		if err != nil {
			return nil, 0, err
		}
		e, err := w.Lstat(".")
		w.Close()
		if err != nil {
			return nil, 0, err
		}
		uid = e.UID
	}
	w, err := walk.Open(dir, lim, uid)
	return w, uid, err
}

func (c *collector) project(dir string, as account) {
	key := filepath.Clean(dir)
	// Refused before it counts as read: the home it lies in may name it too.
	if as.home != "" && elsewhere(dir, as.home, c.known) {
		c.skip(filepath.ToSlash(dir), "other-home")
		return
	}
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	w, err := walk.Open(dir, collectLimits(), as.uid)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			c.skip(filepath.ToSlash(dir), "project-unreadable")
		}
		return
	}
	defer w.Close()
	c.projectEntries(w, dir, as, false)
	// Nested folders are searched for later, and never in a home.
	if !c.isHome(dir) {
		c.later = append(c.later, nestedSearch{dir, as})
	}
}

// nested searches the folders below a project. It runs when every project has
// had its own files read, so that a listed sub-project keeps its rules.
func (c *collector) nested(dir string, as account) {
	w, err := walk.Open(dir, collectLimits(), as.uid)
	if err != nil {
		c.skip(filepath.ToSlash(dir), "project-unreadable")
		return
	}
	defer w.Close()
	c.projectEntries(w, dir, as, true)
}

func (c *collector) projectEntries(w *walk.Walker, dir string, as account, nested bool) {
	w.Owners = as.owners
	base := strings.TrimSuffix(filepath.ToSlash(dir), "/")
	p := place{w: w, user: as.user, project: base, root: catalog.RootProject, nested: nested,
		display: func(rel string) string { return base + "/" + rel }}
	c.entries(p, nil)
	c.walkerNotes(p)
}

// fixed reads the fixed paths: managed settings and system services.
func (c *collector) fixed() {
	rootDir := c.a.fixedRoot
	for _, e := range c.al.ForOS(c.a.goos) {
		if e.Root != catalog.RootFixed {
			continue
		}
		vol, rel, _ := strings.Cut(e.Path, "/")
		dir := rootDir
		if dir == "" {
			dir = vol + "/"
		}
		w, err := walk.Open(dir, collectLimits(), -1)
		if err != nil {
			continue
		}
		p := place{w: w, root: catalog.RootFixed, display: func(r string) string { return vol + "/" + r }}
		ent := e
		ent.Path = rel
		c.entry(p, ent, nil)
		c.walkerNotes(p)
		w.Close()
	}
}

func (c *collector) entries(p place, seen func(catalog.AllowEntry, string, []byte)) {
	for _, e := range c.al.ForOS(c.a.goos) {
		// A leading "*" marks an entry that looks for nested folders.
		if e.Root == p.root && strings.HasPrefix(e.Path, "*/") == p.nested {
			c.entry(p, e, seen)
		}
	}
}

// stopped says that the rule files of an entry are no longer looked for: its
// tool and place are past their limit, and enough files were left out.
func (c *collector) stopped(p place, e catalog.AllowEntry) bool {
	n := c.rules[rulePlace{instructions.CountedTool(e.Kind, p.display(e.Path)), p.root, p.user, p.project}]
	return n != nil && n.stopped
}

func (c *collector) entry(p place, e catalog.AllowEntry, seen func(catalog.AllowEntry, string, []byte)) {
	paths, capped := expand(p.w, e.Path, func(rel string) bool {
		return path.Base(rel) == "node_modules" || c.isHome(p.display(rel))
	})
	if capped {
		dir := cmp.Or(strings.TrimSuffix(p.display(""), "/"), "/")
		c.notes = append(c.notes, fmt.Sprintf("too-many matches of %s: only the first %d under %s were read", e.Path, maxGlobMatches, dir))
	}
	for _, rel := range paths {
		if c.full || c.stopped(p, e) {
			return
		}
		c.file(p, e, rel, seen)
	}
}

// expand turns an allowlist path into the paths that exist, reading only
// directory listings for its "*" segments; capped says matches were left out.
// A leading "*" passes over the folders that skip names.
func expand(w *walk.Walker, pattern string, skip func(rel string) bool) (paths []string, capped bool) {
	segs := strings.Split(pattern, "/")
	cur := []string{""}
	leading := true
	for i, s := range segs {
		leading = leading && s == "*"
		var next []string
		for _, base := range cur {
			if !strings.Contains(s, "*") {
				next = append(next, path.Join(base, s))
				continue
			}
			dir := base
			if dir == "" {
				dir = "."
			}
			last := i == len(segs)-1
			w.Walk(dir, func(e walk.Entry) error {
				if ok, _ := path.Match(s, path.Base(e.Path)); ok && (last != (e.Type == walk.TypeDir)) && !(leading && skip(e.Path)) {
					next = append(next, e.Path)
				}
				if e.Type == walk.TypeDir {
					return walk.SkipDir
				}
				return nil
			})
		}
		if len(next) > maxGlobMatches {
			next, capped = next[:maxGlobMatches], true
		}
		cur = next
	}
	return cur, capped
}

func (c *collector) file(p place, e catalog.AllowEntry, rel string, seen func(catalog.AllowEntry, string, []byte)) {
	shown := p.display(rel)
	st, err := p.w.Lstat(rel)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			c.skip(shown, reasonOf(err))
		}
		return
	}
	// A folder that is a project of its own is reached from the one above too.
	if c.read[shown] {
		return
	}
	c.read[shown] = true
	if len(shown) > maxShownPath {
		c.skip(shown, "path-too-long")
		return
	}
	if st.Type == walk.TypeLink {
		l := bundle.Link{Path: model.T(shown), Target: model.T(st.Target)}
		if c.skip(shown, "link: not followed") {
			c.skippedBytes += entrySize(l)
			c.links = append(c.links, l)
		}
		return
	}
	if e.Credential {
		c.credential(p, e, rel, shown, st)
		return
	}
	var counted *ruleCount
	if tool := instructions.CountedTool(e.Kind, shown); tool != "" && st.Type == walk.TypeRegular {
		at := rulePlace{tool, p.root, p.user, p.project}
		if counted = c.rules[at]; counted == nil {
			counted = &ruleCount{where: cmp.Or(strings.TrimSuffix(p.display(""), "/"), "/")}
			c.rules[at] = counted
		}
		if counted.kept == instructions.MaxPerProject {
			if counted.left == 0 {
				c.cutRules = append(c.cutRules, at)
			}
			counted.left++
			c.cut++
			counted.stopped = c.cut >= maxCutRules
			c.nameCut(shown)
			return
		}
	}
	if len(c.files) >= maxBundleFiles {
		c.full = true
		c.notes = append(c.notes, fmt.Sprintf("the bundle holds at most %d files; the rest were not read", maxBundleFiles))
		return
	}
	c.a.say("reading %s", term(shown))
	data, st, err := p.w.ReadFile(rel, 0)
	if err != nil {
		c.skip(shown, reasonOf(err))
		return
	}
	if seen != nil {
		seen(e, rel, data)
	}
	out := scrub.File(c.eng, data, e.Format, c.key, parse.Limits{MaxBytes: maxCollectFile, Clock: c.a.clock})
	if out.Drop != "" {
		c.skip(shown, out.Drop)
		return
	}
	text, cut := out.Text, false
	if e.Size == catalog.SizeInstructions && len(text) > catalog.InstructionBytes {
		text, cut = cutAtLine(text, catalog.InstructionBytes), true
	}
	// A placeholder can be longer than the secret it stands for.
	if len(text) > maxMemberBytes {
		c.skip(shown, "too-large")
		return
	}
	orig := st.Size
	f := bundle.File{
		Path: model.T(shown), Kind: e.Kind, Scope: e.Scope, User: model.T(p.user), Project: model.T(p.project),
		OrigSize: &orig, Mode: fmt.Sprintf("%04o", st.Mode.Perm()), MTime: st.MTime.UTC().Truncate(time.Second).Format(time.RFC3339),
		Redactions: &bundle.Redactions{Textual: out.Textual, Structural: out.Structural}, Truncated: cut,
	}
	if st.UID >= 0 {
		uid := st.UID
		f.UID = &uid
	}
	if strings.HasSuffix(e.Kind, "skill") && path.Base(rel) == "SKILL.md" {
		f.Siblings, f.SiblingsCut = c.skillFolder(p.w, path.Dir(rel))
	}
	if !c.room(f, len(text)) {
		return
	}
	c.files = append(c.files, f)
	c.contents = append(c.contents, text)
	if counted != nil {
		counted.kept++
	}
}

// room spends the bundle's budgets on a file, and stops the reading when one
// is spent.
func (c *collector) room(f bundle.File, size int) bool {
	// The number, size and digest are filled in when the bundle is written.
	f.Siblings, f.SHA256 = nil, strings.Repeat("0", 64)
	f.N, f.Size = maxBundleFiles, int64(size)
	entry := entrySize(f)
	what, limit := "", 0
	switch {
	case c.contentBytes+size > maxContentBytes:
		what, limit = "files", maxContentBytes
	case c.entryBytes+entry > maxFileEntryBytes:
		what, limit = "file entries", maxFileEntryBytes
	default:
		c.contentBytes, c.entryBytes = c.contentBytes+size, c.entryBytes+entry
		return true
	}
	c.full = true
	c.notes = append(c.notes, fmt.Sprintf("the bundle holds at most %d bytes of %s; the rest were not read", limit, what))
	return false
}

// entrySize is what an entry takes in the manifest.
func entrySize(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return 6 * 4096
	}
	return len(b) + 1
}

// skillFolder names the files beside the SKILL.md in dir, level by level.
// Nothing is opened. cut says that names are missing: a folder or name that
// could not be listed, or more than the bundle holds.
func (c *collector) skillFolder(w *walk.Walker, dir string) (names []model.Text, cut bool) {
	queue := []string{dir}
	for i := 0; i < len(queue); i++ {
		ents, complete := w.List(queue[i])
		cut = cut || !complete
		for _, e := range ents {
			rel := e.Path
			if dir != "." {
				rel = strings.TrimPrefix(e.Path, dir+"/")
			}
			switch {
			case rel == "SKILL.md":
				continue
			case e.Type == walk.TypeDir && strings.Count(rel, "/") < bundle.MaxSiblingDepth-1:
				queue = append(queue, e.Path)
				continue
			case e.Type != walk.TypeRegular:
				rel += "/"
			}
			// A name that cannot be written as it is, or looks like a secret, is left out.
			if len(rel) > bundle.MaxSiblingName || !utf8.ValidString(rel) || strings.Contains(rel, "\n") || c.eng.MatchesShape([]byte(rel)) {
				cut = true
				continue
			}
			quoted, err := jsontext.AppendQuote(nil, rel)
			if len(names) == bundle.MaxSiblings || err != nil || c.siblingBytes+len(quoted)+1 > maxSiblingBytes {
				return names, true
			}
			c.siblingBytes += len(quoted) + 1
			names = append(names, model.T(rel))
		}
	}
	return names, cut
}

// credential records an auth file's metadata and its top-level key names,
// never its content.
func (c *collector) credential(p place, e catalog.AllowEntry, rel, shown string, st walk.Entry) {
	cf := bundle.CredentialFile{Path: model.T(shown), Mode: fmt.Sprintf("%04o", st.Mode.Perm()),
		MTime: st.MTime.UTC().Truncate(time.Second).Format(time.RFC3339)}
	size := st.Size
	cf.Size = &size
	if st.UID >= 0 {
		uid := st.UID
		cf.UID = &uid
	}
	if f, ok := scrub.Format(e.Format); ok {
		if data, _, err := p.w.ReadFile(rel, 1<<20); err == nil {
			if res := parse.Parse(f, data, parse.ConfigLimits(c.a.clock)); res.Tree != nil && res.Tree.Root.Kind == parse.Map {
				for _, en := range res.Tree.Root.Entries {
					if len(en.Key) > 128 || c.eng.MatchesShape([]byte(en.Key)) {
						continue
					}
					if len(cf.JSONKeys) == maxKeyNames {
						c.notes = append(c.notes, fmt.Sprintf("too-many keys in %s: only the first %d are listed", shown, maxKeyNames))
						break
					}
					cf.JSONKeys = append(cf.JSONKeys, model.T(en.Key))
				}
			}
			clear(data)
		}
	}
	if n := entrySize(cf); c.entryBytes+n <= maxFileEntryBytes {
		c.entryBytes += n
		c.creds = append(c.creds, cf)
	} else {
		c.notes = append(c.notes, fmt.Sprintf("the bundle holds at most %d bytes of file entries; not every credential file is listed", maxFileEntryBytes))
	}
	c.skip(shown, "credential-file: metadata only")
}

// skip lists a path that was not read, while there is room for it in the
// manifest, and says whether it did.
func (c *collector) skip(shown, reason string) bool {
	s := bundle.Skipped{Path: model.T(shown), Reason: model.T(reason)}
	// The rule files left out have a budget of their own.
	if reason != instructions.SkipReason {
		n := entrySize(s)
		if c.unlisted > 0 || c.skippedBytes+n > maxSkippedBytes {
			c.unlisted++
			return false
		}
		c.skippedBytes += n
	}
	c.skipped = append(c.skipped, s)
	return true
}

func (c *collector) walkerNotes(p place) {
	for _, n := range p.w.Notes() {
		c.notes = append(c.notes, n.Reason+": "+p.display(n.Path.Raw()))
	}
}

// notesText is notes.txt: what was skipped and why, and the walker's notes.
// It names paths and reasons only, each on a line of its own whatever it holds.
// Too long for a bundle, the list of skipped files is cut before the notes.
func (c *collector) notesText() []byte {
	head := "Collected by muster " + version + "\n"
	var skipped, notes []string
	for _, s := range c.skipped {
		skipped = append(skipped, "skipped "+oneLine(s.Path.Raw()+": "+s.Reason.Raw())+"\n")
	}
	seen := map[string]bool{}
	for _, n := range c.notes {
		if !seen[n] {
			seen[n] = true
			notes = append(notes, "note "+oneLine(n)+"\n")
		}
	}
	size := len(head)
	for _, l := range slices.Concat(skipped, notes) {
		size += len(l)
	}
	left := 0
	if size > maxNotesBytes {
		room := maxNotesBytes - len(head) - 100 // the remark below
		fit := func(lines []string) []string {
			for i, l := range lines {
				if len(l) > room {
					left += len(lines) - i
					return lines[:i]
				}
				room -= len(l)
			}
			return lines
		}
		notes = fit(notes)
		skipped = fit(skipped)
	}
	out := head + strings.Join(skipped, "") + strings.Join(notes, "")
	if left > 0 {
		out += fmt.Sprintf("note too-many lines for notes.txt: %d are not listed\n", left)
	}
	return []byte(out)
}

func oneLine(s string) string { return strings.NewReplacer("\n", "?", "\r", "?").Replace(s) }

// cutAtLine keeps at most max bytes, ending at a line break when there is one.
func cutAtLine(b []byte, max int) []byte {
	b = b[:max]
	if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
		return b[:i+1]
	}
	return b
}

// projectsOf lists the project directories named in a .claude.json: those
// whose entry grants something, up to collect.MaxGranting, then the others
// while fewer than maxProjectsPerUser are listed. left are the rest. A name
// that is not a clean absolute path is ignored; bad says that one with a line
// break was refused.
func projectsOf(raw []byte, goos string) (out, left []string, bad bool) {
	res := parse.Parse(parse.JSON5, raw, parse.Limits{MaxBytes: parse.DefaultConfigBytes * 8})
	if res.Tree == nil {
		return nil, nil, false
	}
	pm := res.Tree.Root.Get("projects")
	if pm == nil || pm.Kind != parse.Map {
		return nil, nil, false
	}
	var listed []string
	seen, grants := map[string]bool{}, map[string]bool{}
	for _, e := range pm.Entries {
		p := e.Key
		if hasLineBreak(p) {
			bad = true
			continue
		}
		ok := len(p) < 4096 && !strings.ContainsRune(p, 0)
		if goos == "windows" {
			ok = ok && len(p) > 3 && p[1] == ':' && (p[2] == '/' || p[2] == '\\')
		} else {
			ok = ok && strings.HasPrefix(p, "/") && path.Clean(p) == p
		}
		if !ok {
			continue
		}
		key := filepath.FromSlash(p)
		if !seen[key] {
			seen[key] = true
			listed = append(listed, key)
		}
		grants[key] = grants[key] || claudecode.Grants(e.Value)
	}
	picked := map[string]bool{}
	for _, p := range listed {
		if grants[p] && len(out) < collect.MaxGranting {
			out, picked[p] = append(out, p), true
		}
	}
	for _, p := range listed {
		switch {
		case picked[p]:
		case len(out) < maxProjectsPerUser:
			out = append(out, p)
		default:
			left = append(left, p)
		}
	}
	return out, left, bad
}

// nameProject names a listed project that was left out, while there is room.
func (c *collector) nameProject(dir string) {
	shown := filepath.ToSlash(dir)
	quoted, _ := jsontext.AppendQuote(nil, shown)
	if c.seen[filepath.Clean(dir)] || c.namedProjects == maxNamedProjects || len(quoted) > maxNamedPath {
		return
	}
	c.seen[filepath.Clean(dir)] = true
	c.namedProjects++
	c.skip(shown, "project-left-out")
}
