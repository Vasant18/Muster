package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
)

func state(t *testing.T, s *census.Snapshot, rule string, subject model.ID) model.FindingState {
	t.Helper()
	for _, f := range s.Findings {
		if f.Rule == rule && f.Subject == subject {
			return f.State
		}
	}
	t.Fatalf("no %s on %s", rule, subject)
	return ""
}

func TestAcceptCommand(t *testing.T) {
	o := officeWorld(t, 1)
	ta := o.ta
	path := filepath.Join(ta.env["MUSTER_HOME"], "tenants", o.slug, "accepted.toml")
	snap, _ := latestSnapshot(t, ta)
	findings := snap.Findings
	first, second := findings[0], findings[1]

	o.do(t, "accept", first.Rule, string(first.Subject), "--reason", "Reviewed with the owner",
		"--by", "bob@example.com", "--days", "90")
	want := `schema = "muster.accepted/1.0"

[[accept]]
rule = "` + first.Rule + `"
subject = "` + string(first.Subject) + `"
reason = "Reviewed with the owner"
by = "bob@example.com"
created = 2027-01-08
expires = 2027-04-08
severity = "` + first.Severity.Name() + `"
findings = [` + recorded(findings, first) + `]
`
	if got := string(read(t, path)); got != want {
		t.Errorf("accepted.toml:\n%s", got)
	}
	if !strings.Contains(ta.out.String(), "until 2027-04-08") {
		t.Errorf("stdout: %s", ta.out.String())
	}

	write(t, path, "# kept\n"+strings.TrimSuffix(want, "\n"))
	hostile := "quoted \"\n[[accept]]\nrule = \"MS-001\"\n‮"
	o.do(t, "accept", second.Rule, string(second.Subject), "--reason", hostile, "--by", "bob@example.com", "--days", "1")
	got := read(t, path)
	entries, err := census.ParseAccepted(got)
	if err != nil || len(entries) != 2 || entries[1].Reason.Raw() != hostile || !strings.HasPrefix(string(got), "# kept\n") {
		t.Fatalf("%v:\n%s", err, got)
	}

	ta.later(time.Minute)
	o.do(t, "census")
	s, _ := latestSnapshot(t, ta)
	for _, f := range []model.Finding{first, second} {
		if got := state(t, s, f.Rule, f.Subject); got != model.StateAccepted {
			t.Errorf("%s: %s", f.Rule, got)
		}
	}

	args := func(rule, subject, reason, by, days string) []string {
		return []string{"accept", rule, subject, "--reason", reason, "--by", by, "--days", days}
	}
	sub := string(first.Subject)
	for _, a := range [][]string{
		args("MS-999", sub, "why not", "bob@example.com", "1"),
		args("MS-001", "nonsense", "why not", "bob@example.com", "1"),
		args("MS-001", sub, "", "bob@example.com", "1"),
		args("MS-001", sub, "why not", "bob", "1"),
		args("MS-001", sub, "why not", "bob@example.com", "0"),
		args("MS-001", sub, "why not", "bob@example.com", "366"),
		args("MS-001", sub, "why not", "bob@example.com", "soon"),
		{"accept", "MS-001", "--reason", "why not", "--by", "bob@example.com", "--days", "1"},
		{"accept", "MS-001", sub, "--by", "bob@example.com", "--days", "1"},
		{"accept", "MS-001", sub, "--reason", "why not", "--by", "bob@example.com"},
	} {
		if c := ta.do(a...); c != exitUsage {
			t.Errorf("%q: exit %d: %s", a, c, ta.err.String())
		}
	}
	if string(read(t, path)) != string(got) {
		t.Error("a refused accept changed the file")
	}

	good := args("MS-001", sub, "why not", "bob@example.com", "1")
	for _, content := range []string{"not toml [", "schema = \"muster.accepted/2.0\"\n",
		"schema = \"muster.accepted/1.0\"\naccept = []\n"} {
		write(t, path, content)
		if c := ta.do(good...); c != exitRefused || string(read(t, path)) != content {
			t.Errorf("%q: exit %d", content, c)
		}
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(ta.dir, "outside.toml")
	write(t, outside, want)
	if err := os.Symlink(outside, path); err != nil {
		t.Skip(err)
	}
	if c := ta.do(good...); c != exitRefused || string(read(t, outside)) != want {
		t.Errorf("link: exit %d: %s", c, ta.err.String())
	}
}

// recorded is the findings list an acceptance of first's rule and subject holds.
func recorded(all []model.Finding, first model.Finding) string {
	var ids []string
	for _, f := range all {
		if f.Rule == first.Rule && f.Subject == first.Subject {
			ids = append(ids, `"`+string(f.ID)+`"`)
		}
	}
	slices.Sort(ids)
	return strings.Join(ids, ", ")
}
