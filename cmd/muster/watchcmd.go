package main

import (
	"crypto/sha256"
	"encoding/binary"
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

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/store"
	"github.com/Vasant18/muster/internal/tenant"
	"github.com/Vasant18/muster/internal/watch"
)

// Limits of --inbox: the most bundles one run imports, and the most entries it
// looks at.
var inboxMax = 1000

var inboxScan = 100000

// watchFileMax is the largest file a run writes; a test lowers it.
var watchFileMax = watch.MaxFile

// watchCmd is one scheduled run: bring in what was given, take a census, and
// write what changed since the census before to a folder. It does not loop or
// wait; the operator's scheduler starts it again.
func (a *app) watchCmd(args []string) int {
	flags := flag.NewFlagSet("watch", flag.ContinueOnError)
	slug := flags.String("tenant", "", "")
	out := flags.String("out", "", "")
	every := flags.String("expect-every", "", "")
	format := flags.String("format", "md", "")
	collect := flags.Bool("collect", false, "")
	inbox := flags.String("inbox", "", "")
	bundles, err := parseArgs(flags, args)
	if err != nil || *out == "" {
		return a.usage("watch")
	}
	formats, ok := watchFormats(*format)
	if !ok {
		return a.usage("watch")
	}
	var expected time.Duration
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "expect-every" {
			expected, err = watch.ParseInterval(*every)
		}
	})
	if err != nil {
		a.say("--expect-every wants a duration from %s to %s, such as 25h or 90m", watch.MinInterval, watch.MaxInterval)
		return exitUsage
	}

	tenant.RestrictUmask()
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
	wroot, err := t.Sub("watch")
	if err != nil {
		return a.fail("watch", err)
	}
	defer wroot.Close()
	lock, err := watch.Acquire(wroot)
	if errors.Is(err, watch.ErrBusy) {
		a.say("tenant %s: another watch run holds the lock; nothing was done", t.Slug)
		return exitBusy
	}
	if err != nil {
		return a.fail("watch lock", err)
	}
	defer lock.Release()

	var in inboxRead
	if *inbox != "" {
		if in, code = a.readInbox(t, *inbox); code != exitOK {
			return code
		}
		bundles = append(in.paths, bundles...)
	}
	homeDir, err := a.homeDir()
	if err != nil {
		return a.fail("MUSTER_HOME", err)
	}
	ob, err := watch.OpenOutbox(*out, homeDir, t.Slug)
	if err != nil {
		return a.fail(*out, err)
	}
	defer ob.Close()

	st, done, err := snapshots(t)
	if err != nil {
		return a.fail("snapshots", err)
	}
	defer done()
	latest, err := latestCensus(st)
	if err != nil {
		return a.unreadable("the latest snapshot", err)
	}
	now := a.clock.Now()
	if latest != nil && latest.TakenAt.After(now) {
		a.say("refused: the latest census is dated %s, which is in the future by the clock of this machine; check the clock", latest.TakenAt.UTC().Format(time.RFC3339))
		return exitRefused
	}

	// Said here so that nothing later can stop the run before it is said.
	missedSaid := latest != nil && watch.Missed(now.Sub(latest.TakenAt), expected)
	if missedSaid {
		a.say("missed run: the last census was taken %s before this run; a run was expected every %s", now.Sub(latest.TakenAt).Truncate(time.Second), expected)
	}

	worst := exitOK
	if in.incomplete {
		worst = exitRefused
	}
	if *collect {
		worst = max(worst, a.collectInto(t))
	}
	if len(bundles) > 0 {
		worst = max(worst, a.importMany(t, bundles))
	}
	// One bad bundle must not stop the census of every other machine.
	snap, code := a.buildCensus(t)
	if snap == nil {
		return max(worst, code)
	}
	worst = max(worst, code)
	data, err := snap.Encode()
	if err != nil {
		return a.internal(err)
	}

	previous, code := a.previousCensus(t, st, store.Name(snap.TakenAt, data))
	if code != exitOK {
		return code
	}
	run := watch.Run{Tenant: t.Slug, Census: snap.TakenAt, Expected: expected, Notes: in.notes}
	if previous != nil {
		run.Previous = previous.TakenAt
	}
	kind, files, code := a.watchFiles(t, run, previous, snap, formats)
	if files == nil {
		return code
	}
	worst = max(worst, code)
	for _, f := range formats {
		name := watch.FileName(t.Slug, kind, snap.TakenAt, files[f], f)
		wrote, err := ob.WriteOnce(name, files[f])
		if err != nil {
			return a.fail(name, err)
		}
		if wrote {
			fmt.Fprintf(a.stdout, "wrote %s\n", term(filepath.Join(*out, name)))
		} else {
			fmt.Fprintf(a.stdout, "nothing new: %s already holds this run\n", term(filepath.Join(*out, name)))
		}
	}
	// The snapshot is stored after the file is written: a run that could not
	// write its file leaves the next run to cover the same changes again.
	if code := a.storeCensus(t, snap, data); code != exitOK {
		return code
	}
	if run.First() {
		a.say("first run: this census is a baseline; there is no earlier census to compare with")
	}
	if run.Missed() {
		if !missedSaid {
			a.say("missed run: the last census was taken %s before this one; a run was expected every %s", run.Gap(), run.Expected)
		}
		if worst == exitOK {
			worst = exitMissed
		}
	}
	return worst
}

// watchFormats reads --format: md and json, in that order, each once.
func watchFormats(s string) ([]string, bool) {
	want := map[string]bool{}
	for f := range strings.SplitSeq(s, ",") {
		if f != "md" && f != "json" {
			return nil, false
		}
		want[f] = true
	}
	var out []string
	for _, f := range []string{"md", "json"} {
		if want[f] {
			out = append(out, f)
		}
	}
	return out, true
}

// previousCensus is the newest stored snapshot that sorts before own, which is
// the name the new census will have. A census that is already stored (the same
// run again) has its own earlier neighbour, so it gets the same answer.
func (a *app) previousCensus(t *tenant.Tenant, st *store.Store, own string) (*census.Snapshot, int) {
	names, err := st.List()
	if err != nil {
		return nil, a.fail("snapshots", err)
	}
	var before string
	for _, n := range names {
		if n < own {
			before = n
		}
	}
	if before == "" {
		return nil, exitOK
	}
	return a.readCensus(stored{t, st, names}, before)
}

// watchFiles builds the content of each file of the run: a baseline for the
// first one, else the diff that `muster diff` would print. A diff too long for
// a file is replaced by its counts, with exitRefused, so that the census is
// stored and the next run has less to cover. No files means the run cannot go on.
func (a *app) watchFiles(t *tenant.Tenant, run watch.Run, previous, snap *census.Snapshot, formats []string) (string, map[string][]byte, int) {
	files := map[string][]byte{}
	if previous == nil {
		base := baselineOf(snap)
		for _, f := range formats {
			switch f {
			case "md":
				files[f] = append(watch.Header(run), watch.BaselineMarkdown(base)...)
			case "json":
				doc := run.Document("baseline")
				doc.Baseline = &base
				data, err := encodeJSON(doc)
				if err != nil {
					return "", nil, a.internal(err)
				}
				files[f] = data
			}
		}
		return "baseline", files, exitOK
	}
	d, err := census.Compare(previous, snap)
	if err != nil {
		return "", nil, a.unreadable("diff", err)
	}
	for _, f := range formats {
		switch f {
		case "md":
			set, err := t.Settings(toml.Unmarshal)
			if err != nil {
				return "", nil, a.unreadable("tenant.toml", err)
			}
			files[f] = append(watch.Header(run), report.DiffMarkdown(t.Slug, model.T(set.Name), reportDiff(previous, snap, d))...)
		case "json":
			doc := run.Document("diff")
			doc.Diff = &d
			data, err := encodeJSON(doc)
			if err != nil {
				return "", nil, a.internal(err)
			}
			files[f] = data
		}
	}
	code := exitOK
	for _, f := range formats {
		size := len(files[f])
		if size <= watchFileMax {
			continue
		}
		code = exitRefused
		note := fmt.Sprintf("the list of changes would be %d bytes, over the limit of %d, so this file holds counts only", size, watchFileMax)
		a.say("the %s file: %s; muster diff --out FILE writes the list until the next census", f, note)
		cut, sum := run, summaryOf(d, snap)
		cut.Notes = append(slices.Clone(run.Notes), note)
		if f == "md" {
			files[f] = append(watch.Header(cut), watch.SummaryMarkdown(sum)...)
			continue
		}
		doc := cut.Document("summary")
		doc.Summary = &sum
		data, err := encodeJSON(doc)
		if err != nil {
			return "", nil, a.internal(err)
		}
		files[f] = data
	}
	return "diff", files, code
}

func summaryOf(d census.Diff, s *census.Snapshot) watch.Summary {
	sum := watch.Summary{Added: len(d.Added), Removed: len(d.Removed), Changed: len(d.Changed),
		FindingsNew: map[string]int{}, FindingsClosed: len(d.FindingsClosed),
		Unread: len(d.Unread), FindingsUnread: len(d.FindingsUnread)}
	severity := make(map[model.ID]model.Severity, len(s.Findings))
	for _, f := range s.Findings {
		severity[f.ID] = f.Severity
	}
	for _, f := range d.FindingsNew {
		sum.FindingsNew[severity[f.ID].Name()]++
	}
	return sum
}

func baselineOf(s *census.Snapshot) watch.Baseline {
	b := watch.Baseline{Records: len(s.Records), OpenFindings: map[string]int{}}
	for _, r := range s.Records {
		if r.RecordKind() == model.KindAgent {
			b.Agents++
		}
	}
	for sev, n := range openBySeverity(s) {
		b.OpenFindings[sev.Name()] = n
	}
	return b
}

// inboxRead is what a run takes from its inbox.
type inboxRead struct {
	paths      []string
	notes      []string
	incomplete bool // a bundle that is not imported yet was left out
}

// readInbox picks at most inboxMax bundles of an inbox folder. Bundles stay in
// the folder after an import, so those come last and do not use up the places.
// A link, a folder or another file kind with a bundle's name is skipped and
// counted; the notes carry every count into the run's file.
func (a *app) readInbox(t *tenant.Tenant, dir string) (inboxRead, int) {
	var in inboxRead
	fi, err := os.Lstat(dir)
	if err != nil {
		return in, a.fail(dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		a.say("%s: refused: the inbox must be a folder and not a link", term(dir))
		return in, exitRefused
	}
	f, err := os.Open(dir)
	if err != nil {
		return in, a.fail(dir, err)
	}
	defer f.Close()
	entries, err := f.ReadDir(inboxScan)
	if err != nil && !errors.Is(err, io.EOF) {
		return in, a.fail(dir, err)
	}
	note := func(format string, args ...any) {
		in.notes = append(in.notes, fmt.Sprintf(format, args...))
		a.say("%s", in.notes[len(in.notes)-1])
	}
	if len(entries) == inboxScan {
		note("the inbox listing was cut at %d entries; later entries were not looked at", inboxScan)
		in.incomplete = true
	}
	stored, err := storedBundles(t)
	if err != nil {
		return in, a.fail("bundles", err)
	}
	var fresh, again []string
	skipped := 0
	for _, e := range entries {
		// A sealed bundle is stored under the plain name of what is in it.
		held := e.Name()
		if bundle.ValidSealedName(held) {
			held = bundle.PlainName(held)
		}
		switch {
		case !bundle.ValidName(held):
		case !e.Type().IsRegular():
			a.say("%s: skipped: not a regular file", term(e.Name()))
			skipped++
		case stored[held]:
			again = append(again, e.Name())
		default:
			fresh = append(fresh, e.Name())
		}
	}
	if skipped > 0 {
		in.notes = append(in.notes, fmt.Sprintf("%d inbox entr(ies) skipped: not a regular file", skipped))
	}
	fresh = inTurns(fresh, a.clock.Now())
	if left := len(fresh) - inboxMax; left > 0 {
		note("%d bundle(s) left for the next run: the inbox holds more than %d that are not imported", left, inboxMax)
		in.incomplete = true
		fresh = fresh[:inboxMax]
	}
	slices.Sort(again)
	if left := len(fresh) + len(again) - inboxMax; left > 0 {
		note("%d bundle(s) not read again: a bundle with the same name is already imported", left)
		again = again[:len(again)-left]
	}
	for _, n := range append(fresh, again...) {
		in.paths = append(in.paths, filepath.Join(dir, n))
	}
	return in, exitOK
}

// storedBundles is the set of bundle names the tenant holds.
func storedBundles(t *tenant.Tenant) (map[string]bool, error) {
	r, err := t.Sub("bundles")
	if err != nil {
		return nil, err
	}
	defer r.Close()
	hosts, err := fs.ReadDir(r.FS(), ".")
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, h := range hosts {
		if !h.IsDir() {
			continue
		}
		files, err := fs.ReadDir(r.FS(), h.Name())
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			names[f.Name()] = true
		}
	}
	return names, nil
}

// inTurns orders bundle names so that each machine named in them gets one
// place before any gets a second. The machine that starts changes with the
// time, and so does part of each machine's own order, so bundles that are
// refused in every run cannot hold the same places for ever. A name dated after
// now comes last.
func inTurns(names []string, now time.Time) []string {
	const layout = "20060102T150405Z"
	const tail = len("-" + layout)
	names = slices.Clone(names)
	slices.Sort(names)
	slices.Reverse(names)
	latest := now.UTC().Format(layout)
	byHost, future := map[string][]string{}, []string{}
	var hosts []string
	for _, n := range names {
		stem := strings.TrimSuffix(strings.TrimSuffix(n, ".muster.tgz"), ".muster.sealed")
		h, at := stem[:len(stem)-tail], stem[len(stem)-len(layout):]
		if at > latest {
			future = append(future, n)
			continue
		}
		if byHost[h] == nil {
			hosts = append(hosts, h)
		}
		byHost[h] = append(byHost[h], n)
	}
	sum := sha256.Sum256([]byte(now.UTC().Format(time.RFC3339Nano)))
	seed := int(binary.BigEndian.Uint32(sum[:]) >> 1)
	hosts = rotate(hosts, seed)
	for h, own := range byHost {
		byHost[h] = newestAndRotating(own, seed)
	}
	out := make([]string, 0, len(names))
	for turn, left := 0, len(names)-len(future); left > 0; turn++ {
		for _, h := range hosts {
			if turn < len(byHost[h]) {
				out = append(out, byHost[h][turn])
				left--
			}
		}
	}
	return append(out, rotate(future, seed)...)
}

func rotate(s []string, by int) []string {
	if len(s) == 0 {
		return s
	}
	by %= len(s)
	return append(slices.Clone(s[by:]), s[:by]...)
}

// newestAndRotating takes in turn the newest name left and the next one of an
// order that moves with the seed.
func newestAndRotating(newestFirst []string, seed int) []string {
	from := [2][]string{newestFirst, rotate(newestFirst, seed/7)}
	taken := make(map[string]bool, len(newestFirst))
	out := make([]string, 0, len(newestFirst))
	for i := seed; len(out) < len(newestFirst); i++ {
		l := &from[i%2]
		for len(*l) > 0 && taken[(*l)[0]] {
			*l = (*l)[1:]
		}
		if len(*l) > 0 {
			taken[(*l)[0]] = true
			out = append(out, (*l)[0])
		}
	}
	return out
}
