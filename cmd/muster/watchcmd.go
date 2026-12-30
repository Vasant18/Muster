package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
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

const inboxScan = 100000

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

	var notes []string
	if *inbox != "" {
		files, n, code := a.inboxBundles(*inbox)
		if code != exitOK {
			return code
		}
		bundles, notes = append(files, bundles...), n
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

	worst := exitOK
	if *collect {
		worst = a.collectInto(t)
	}
	if len(bundles) > 0 {
		worst = max(worst, a.importMany(t, bundles))
	}
	if worst == exitInternal {
		return worst
	}
	snap, code := a.buildCensus(t)
	if snap == nil {
		if latest != nil && watch.Missed(now.Sub(latest.TakenAt), expected) {
			a.say("missed run: the last census was taken %s before this run; a run was expected every %s", now.Sub(latest.TakenAt).Truncate(time.Second), expected)
		}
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
	run := watch.Run{Tenant: t.Slug, Census: snap.TakenAt, Expected: expected, Notes: notes}
	if previous != nil {
		run.Previous = previous.TakenAt
	}
	kind, files, code := a.watchFiles(t, run, previous, snap, formats)
	if code != exitOK {
		return code
	}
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
		a.say("missed run: the last census was taken %s before this one; a run was expected every %s", run.Gap(), run.Expected)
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
// first one, else the diff that `muster diff` would print.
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
	for f, data := range files {
		if len(data) > watchFileMax {
			a.say("refused: the %s file would be %d bytes, over the limit of %d; nothing was written and the census was not stored; run muster census, then muster diff --out FILE", f, len(data), watchFileMax)
			return "", nil, exitRefused
		}
	}
	return "diff", files, exitOK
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

// inboxBundles lists the bundles in an inbox folder, oldest name first, up to
// inboxMax. A link, a folder or another file kind with a bundle's name is
// skipped and counted; the notes carry every count into the run's file.
func (a *app) inboxBundles(dir string) ([]string, []string, int) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, nil, a.fail(dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		a.say("%s: refused: the inbox must be a folder and not a link", term(dir))
		return nil, nil, exitRefused
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, nil, a.fail(dir, err)
	}
	defer f.Close()
	entries, err := f.ReadDir(inboxScan)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, a.fail(dir, err)
	}
	slices.SortFunc(entries, func(x, y os.DirEntry) int { return strings.Compare(x.Name(), y.Name()) })
	var notes, names []string
	if len(entries) == inboxScan {
		notes = append(notes, fmt.Sprintf("the inbox listing was cut at %d entries; later entries were not looked at", inboxScan))
		a.say("%s", notes[len(notes)-1])
	}
	skipped := 0
	for _, e := range entries {
		switch {
		case !bundle.ValidName(e.Name()):
		case !e.Type().IsRegular():
			a.say("%s: skipped: not a regular file", term(e.Name()))
			skipped++
		default:
			names = append(names, e.Name())
		}
	}
	if skipped > 0 {
		notes = append(notes, fmt.Sprintf("%d inbox entr(ies) skipped: not a regular file", skipped))
	}
	if len(names) > inboxMax {
		notes = append(notes, fmt.Sprintf("%d bundle(s) left for the next run: the inbox holds more than %d", len(names)-inboxMax, inboxMax))
		a.say("%s", notes[len(notes)-1])
		names = names[:inboxMax]
	}
	paths := make([]string, len(names))
	for i, n := range names {
		paths[i] = filepath.Join(dir, n)
	}
	return paths, notes, exitOK
}
