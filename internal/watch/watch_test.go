package watch

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

var t1 = time.Date(2027, 1, 9, 9, 12, 44, 0, time.UTC)

func TestParseInterval(t *testing.T) {
	good := map[string]time.Duration{
		"25h": 25 * time.Hour, "90m": 90 * time.Minute, "1m": time.Minute, "1h30m": 90 * time.Minute,
		"8784h": 366 * 24 * time.Hour, "60s": time.Minute, "+2h": 2 * time.Hour,
	}
	for in, want := range good {
		got, err := ParseInterval(in)
		if err != nil || got != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "0", "0s", "-1h", "59s", "1ms", "8785h", "9223372036854775807h", "366d", "1e3h", "abc", "1h ", " 1h", "NaN", "25"} {
		if _, err := ParseInterval(in); !errors.Is(err, ErrInterval) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func FuzzParseInterval(f *testing.F) {
	for _, s := range []string{"25h", "1m", "8784h", "", "-5m", "1h1m1s", "99999999h", "1.5h", "\x00", "5µs"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseInterval(s)
		if err != nil {
			if !errors.Is(err, ErrInterval) {
				t.Fatalf("%q: an error that is not ErrInterval: %v", s, err)
			}
			return
		}
		if d < MinInterval || d > MaxInterval {
			t.Fatalf("%q: %v is out of bounds", s, d)
		}
	})
}

func TestMissed(t *testing.T) {
	const h = time.Hour
	for _, c := range []struct {
		gap, expected time.Duration
		want          bool
	}{
		{24 * h, 25 * h, false},
		{25 * h, 25 * h, false},
		{25*h + 1, 25 * h, true},
		{72 * h, 25 * h, true},
		{72 * h, 0, false},
		{0, 25 * h, false},
	} {
		if got := Missed(c.gap, c.expected); got != c.want {
			t.Errorf("gap %v, expected %v: %v", c.gap, c.expected, got)
		}
	}
}

func run(prev time.Time, expected time.Duration) Run {
	return Run{Tenant: "acme", Census: t1, Previous: prev, Expected: expected}
}

func TestRunStates(t *testing.T) {
	first := run(time.Time{}, 25*time.Hour)
	if !first.First() || first.Missed() || first.Gap() != 0 {
		t.Errorf("first run: %+v", first)
	}
	onTime := run(t1.Add(-24*time.Hour), 25*time.Hour)
	if onTime.First() || onTime.Missed() || onTime.Gap() != 24*time.Hour {
		t.Errorf("on time: %+v", onTime)
	}
	late := run(t1.Add(-72*time.Hour), 25*time.Hour)
	if !late.Missed() {
		t.Error("a gap of 72h against 25h is not missed")
	}
	unchecked := run(t1.Add(-72*time.Hour), 0)
	if unchecked.Missed() {
		t.Error("no expected interval, so nothing is missed")
	}
}

func TestHeaderSaysEachState(t *testing.T) {
	for name, c := range map[string]struct {
		r    Run
		want []string
		not  []string
	}{
		"first":  {run(time.Time{}, 25*time.Hour), []string{"Result: first run", "baseline", "no earlier census"}, []string{"MISSED"}},
		"ontime": {run(t1.Add(-24*time.Hour), 25*time.Hour), []string{"Result: on time", "24h0m0s", "Expected every: 25h0m0s"}, []string{"MISSED", "baseline"}},
		"missed": {run(t1.Add(-72*time.Hour), 25*time.Hour), []string{"Result: MISSED RUN", "72h0m0s", "whole 72h0m0s", "Nothing was filled in"}, []string{"Result: on time"}},
		"no-interval": {run(t1.Add(-72*time.Hour), 0), []string{"Result: not checked", "no expected interval"},
			[]string{"MISSED", "Expected every"}},
	} {
		h := string(Header(c.r))
		for _, w := range c.want {
			if !strings.Contains(h, w) {
				t.Errorf("%s: no %q in\n%s", name, w, h)
			}
		}
		for _, w := range c.not {
			if strings.Contains(h, w) {
				t.Errorf("%s: %q in\n%s", name, w, h)
			}
		}
		if !strings.HasPrefix(h, "# Watch run\n") || !strings.Contains(h, "Tenant: acme") {
			t.Errorf("%s: header start\n%s", name, h)
		}
	}
}

func TestHeaderListsNotes(t *testing.T) {
	r := run(t1.Add(-time.Hour), time.Hour)
	r.Notes = []string{"3 bundle(s) were left for the next run"}
	if h := string(Header(r)); !strings.Contains(h, "- 3 bundle(s) were left for the next run") || !strings.Contains(h, "Notes") {
		t.Errorf("no note in\n%s", h)
	}
	if h := string(Header(run(t1.Add(-time.Hour), time.Hour))); strings.Contains(h, "Notes") {
		t.Errorf("a notes list without notes\n%s", h)
	}
}

func TestTheCountsSayWhatWasNotChecked(t *testing.T) {
	const line = "- Not checked, because their place was not fully read: 2 records and 3 findings\n"
	if md := string(SummaryMarkdown(Summary{Unread: 2, FindingsUnread: 3})); !strings.Contains(md, line) {
		t.Errorf("no %q in\n%s", line, md)
	}
	if md := string(SummaryMarkdown(Summary{})); strings.Contains(md, "Not checked") {
		t.Errorf("a line about nothing in\n%s", md)
	}
}

func TestDocumentJSONStates(t *testing.T) {
	d := run(t1.Add(-72*time.Hour), 25*time.Hour).Document("diff")
	if d.Schema != Schema || d.Tenant != "acme" || !d.Missed || *d.GapSeconds != 72*3600 || *d.ExpectedSeconds != 25*3600 || d.Previous == nil {
		t.Errorf("%+v", d)
	}
	b := run(time.Time{}, 0).Document("baseline")
	if b.Previous != nil || b.GapSeconds != nil || b.ExpectedSeconds != nil || b.Missed {
		t.Errorf("%+v", b)
	}
}

var wantName = regexp.MustCompile(`^[a-z0-9-]{1,40}-(diff|baseline)-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\.(md|json)$`)

func TestFileName(t *testing.T) {
	a := FileName("acme", "diff", t1, []byte("one"), "md")
	if !wantName.MatchString(a) || !strings.HasPrefix(a, "acme-diff-20270109T091244Z-") || !strings.HasSuffix(a, ".md") {
		t.Fatalf("%s", a)
	}
	if b := FileName("acme", "diff", t1, []byte("one"), "md"); a != b {
		t.Errorf("the same content is named %s and %s", a, b)
	}
	if b := FileName("acme", "diff", t1, []byte("two"), "md"); a == b {
		t.Error("other content has the same name")
	}
	if b := FileName("acme", "diff", t1.Add(time.Second), []byte("one"), "md"); a == b {
		t.Error("another time has the same name")
	}
	local := t1.In(time.FixedZone("x", 5*3600))
	if b := FileName("acme", "diff", local, []byte("one"), "md"); a != b {
		t.Errorf("the name depends on the zone: %s", b)
	}
	if b := FileName("beta", "diff", t1, []byte("one"), "md"); a == b || !strings.HasPrefix(b, "beta-") {
		t.Errorf("another tenant has the name %s", b)
	}
}

func TestValidNameAcceptsOnlyOurNames(t *testing.T) {
	good := FileName("acme", "baseline", t1, []byte("x"), "json")
	if !validName(good) {
		t.Errorf("%s", good)
	}
	for _, bad := range []string{"", "../" + good, good + "x", "diff.md", ".hidden-diff-20270109T091244Z-0123456789ab.md",
		"acme-diff-20270109T091244Z-0123456789ab.txt", "acme-diff-20270109T091244Z-0123456789ab.md/", "Acme-diff-20270109T091244Z-0123456789ab.md",
		"acme-other-20270109T091244Z-0123456789ab.md", "acme-diff-20270109T091244Z-0123456789AB.md", "a/b-diff-20270109T091244Z-0123456789ab.md"} {
		if validName(bad) {
			t.Errorf("%q is accepted", bad)
		}
	}
}
