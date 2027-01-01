// Package watch is what one `muster watch` run needs besides the census: the
// interval the operator expects between runs and the check for a missed run,
// the files a run writes and the folder they go to, and the lock that keeps
// two runs of one tenant apart. It never waits and starts nothing: the
// operator's scheduler starts each run.
package watch

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/census"
)

// Schema is the JSON file a run writes.
const Schema = "muster.watch/1.0"

// Bounds of --expect-every.
const (
	MinInterval = time.Minute
	MaxInterval = 366 * 24 * time.Hour
)

// ErrInterval is returned for an interval that cannot be used.
var ErrInterval = errors.New("watch: not an interval of 1m to 8784h such as 25h or 90m")

// ParseInterval reads --expect-every.
func ParseInterval(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil || d < MinInterval || d > MaxInterval {
		return 0, ErrInterval
	}
	return d, nil
}

// Missed says that more time passed between two censuses than the operator
// expected. With no expected interval nothing is missed.
func Missed(gap, expected time.Duration) bool { return expected > 0 && gap > expected }

// Run is what the header of a run's file says about the run.
type Run struct {
	Tenant   string
	Census   time.Time
	Previous time.Time // zero for the first run of a tenant
	Expected time.Duration
	Notes    []string // limits and skips, in our own words and counts
}

// First reports that there was no census before this one.
func (r Run) First() bool { return r.Previous.IsZero() }

// Gap is the time since the previous census, in whole seconds.
func (r Run) Gap() time.Duration {
	if r.First() {
		return 0
	}
	return r.Census.Truncate(time.Second).Sub(r.Previous.Truncate(time.Second))
}

// Missed reports that the gap is longer than the expected interval.
func (r Run) Missed() bool { return !r.First() && Missed(r.Gap(), r.Expected) }

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Header is the top of the Markdown file. Every word of it is ours: the
// tenant is a checked slug, the rest are times and counts.
func Header(r Run) []byte {
	var b strings.Builder
	b.WriteString("# Watch run\n\n")
	fmt.Fprintf(&b, "- Tenant: %s\n- This census: %s\n", r.Tenant, stamp(r.Census))
	switch {
	case r.First():
		b.WriteString("- Previous census: none\n")
	default:
		fmt.Fprintf(&b, "- Previous census: %s (%s earlier)\n", stamp(r.Previous), r.Gap())
	}
	if r.Expected > 0 {
		fmt.Fprintf(&b, "- Expected every: %s\n", r.Expected)
	}
	switch {
	case r.First():
		b.WriteString("- Result: first run\n\n")
		b.WriteString("This is the first census for this tenant, so it is a baseline: there is no earlier census to compare it with.\n")
	case r.Missed():
		b.WriteString("- Result: MISSED RUN\n\n")
		fmt.Fprintf(&b, "A run was missed: the last census was taken %s before this one, and a run was expected every %s. "+
			"The changes below cover the whole %s. Nothing was filled in for the runs that did not happen.\n", r.Gap(), r.Expected, r.Gap())
	case r.Expected > 0:
		b.WriteString("- Result: on time\n")
	default:
		b.WriteString("- Result: not checked\n\n")
		b.WriteString("There was no expected interval, so a missed run cannot be seen.\n")
	}
	if len(r.Notes) > 0 {
		b.WriteString("\nNotes:\n\n")
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}
	b.WriteString("\n")
	return []byte(b.String())
}

// Baseline is what the first run of a tenant says about its census instead of
// a diff.
type Baseline struct {
	Records      int            `json:"records"`
	Agents       int            `json:"agents"`
	OpenFindings map[string]int `json:"open_findings"`
}

// BaselineMarkdown is the body of the first run's file.
func BaselineMarkdown(b Baseline) []byte {
	var s strings.Builder
	s.WriteString("# Baseline census\n\n")
	fmt.Fprintf(&s, "- Records: %d\n- Agents: %d\n- Open findings: %s", b.Records, b.Agents, bySeverity(b.OpenFindings))
	s.WriteString("\n\nThe next run compares its census with this one.\n")
	return []byte(s.String())
}

// Summary is what a run's file holds when the list of changes is too long
// for it.
type Summary struct {
	Added          int            `json:"added"`
	Removed        int            `json:"removed"`
	Changed        int            `json:"changed"`
	FindingsNew    map[string]int `json:"findings_new"`
	FindingsClosed int            `json:"findings_closed"`
	Unread         int            `json:"unread,omitempty"`
	FindingsUnread int            `json:"findings_unread,omitempty"`
}

// SummaryMarkdown is the body of a file that holds counts only.
func SummaryMarkdown(s Summary) []byte {
	out := fmt.Appendf(nil, "# Counts of the changes since the last census\n\n- Records added: %d\n- Records removed: %d\n- Records changed: %d\n- New findings: %s\n- Closed findings: %d\n",
		s.Added, s.Removed, s.Changed, bySeverity(s.FindingsNew), s.FindingsClosed)
	if s.Unread+s.FindingsUnread > 0 {
		out = fmt.Appendf(out, "- Not checked, because their place was not fully read: %d records and %d findings\n", s.Unread, s.FindingsUnread)
	}
	return out
}

// bySeverity is a total, and its parts from the most severe down.
func bySeverity(counts map[string]int) string {
	total := 0
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if n := counts[sev]; n > 0 {
			total += n
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	if total == 0 {
		return "0"
	}
	return fmt.Sprintf("%d (%s)", total, strings.Join(parts, ", "))
}

// Document is the JSON file of a run.
type Document struct {
	Schema          string       `json:"schema"`
	Tenant          string       `json:"tenant"`
	Run             string       `json:"run"` // diff, summary or baseline
	Census          time.Time    `json:"census"`
	Previous        *time.Time   `json:"previous,omitempty"`
	GapSeconds      *int64       `json:"gap_seconds,omitempty"`
	ExpectedSeconds *int64       `json:"expected_every_seconds,omitempty"`
	Missed          bool         `json:"missed"`
	Notes           []string     `json:"notes,omitempty"`
	Diff            *census.Diff `json:"diff,omitempty"`
	Summary         *Summary     `json:"summary,omitempty"`
	Baseline        *Baseline    `json:"baseline,omitempty"`
}

// Document starts the JSON file of the run; the caller sets Diff, Summary or
// Baseline.
func (r Run) Document(kind string) Document {
	d := Document{Schema: Schema, Tenant: r.Tenant, Run: kind, Census: r.Census.UTC(), Missed: r.Missed(), Notes: r.Notes}
	if !r.First() {
		p, gap := r.Previous.UTC(), int64(r.Gap()/time.Second)
		d.Previous, d.GapSeconds = &p, &gap
	}
	if r.Expected > 0 {
		e := int64(r.Expected / time.Second)
		d.ExpectedSeconds = &e
	}
	return d
}

var namePattern = regexp.MustCompile(`^[a-z0-9-]{1,40}-(diff|baseline)-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\.(md|json)$`)

func validName(name string) bool { return namePattern.MatchString(name) }

// FileName is the name a run's file gets: the tenant, whether it holds a diff
// or a baseline, the census time and a digest of the content. The same census
// and the same content give the same name, so a second run writes nothing.
func FileName(tenant, kind string, census time.Time, content []byte, ext string) string {
	sum := sha256.Sum256(content)
	return tenant + "-" + kind + "-" + census.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(sum[:])[:12] + "." + ext
}
