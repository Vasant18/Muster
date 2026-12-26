package census

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/model"
)

func exportOf(entries ...string) []byte { return []byte("[" + strings.Join(entries, ",") + "]") }

func regEntry(name, status string, musterID model.ID) string {
	attrs := ""
	if musterID != "" {
		attrs = fmt.Sprintf(`,"attrs":{"muster_id":%q}`, string(musterID))
	}
	return fmt.Sprintf(`{"name":%q,"owner":"sam@example.com","roles":["coder"],"status":%q%s}`, name, status, attrs)
}

func mapFile(lines ...string) []byte {
	return []byte("schema = \"muster.registry-map/1.0\"\n[map]\n" + strings.Join(lines, "\n") + "\n")
}

func loadReg(t *testing.T, at time.Time, export, mapData []byte) *Registry {
	t.Helper()
	r, err := LoadRegistry(export, at, mapData)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func withRegistry(at time.Time, r *Registry) Options {
	o := opts(at)
	o.Registry = r
	return o
}

func registryOf(s *Snapshot, host string) model.Registry {
	return s.index()[idsOf(host, base()).agent].(*model.Agent).Registry
}

func TestRegistryKnownUnknownStale(t *testing.T) {
	a, b, c := idsOf("a", base()), idsOf("b", base()), idsOf("c", base())
	export := exportOf(
		regEntry("agent-a", "active", a.agent),
		regEntry("agent-b", "active", ""),
		regEntry("ghost", "active", ""),
		regEntry("retired", "disabled", ""))
	mp := mapFile(fmt.Sprintf("%s = \"agent-b\"", b.agent))
	s := take(t, withRegistry(t0, loadReg(t, t0, export, mp)), week(t0, "", nil), nil)

	if registryOf(s, "a") != model.RegistryKnown || registryOf(s, "b") != model.RegistryKnown {
		t.Errorf("a by attrs.muster_id and b by the map must be known: %v %v", registryOf(s, "a"), registryOf(s, "b"))
	}
	if registryOf(s, "c") != model.RegistryUnknown {
		t.Errorf("c is in no registry entry: %v", registryOf(s, "c"))
	}
	if len(findingsOf(s, "MS-041", a.agent))+len(findingsOf(s, "MS-041", b.agent)) != 0 {
		t.Error("a known agent raised MS-041")
	}
	if len(findingsOf(s, "MS-041", c.agent)) != 1 {
		t.Error("an unknown agent must raise MS-041")
	}
	if len(findingsOf(s, "MS-042", "")) != 0 {
		t.Error("nothing is stale on the day the registry is loaded")
	}
	if s.Registry == nil || s.Registry.LoadedAt != t0 || len(noticesOf(s, NoticeRegistryOff)) != 0 {
		t.Errorf("registry state %+v, notices %+v", s.Registry, s.Notices)
	}

	// The export is reloaded every week. "ghost" was never matched, and
	// reloading must not start its clock again: it goes stale after 30 days.
	prev := s
	for w := 1; w <= 5; w++ {
		at := t0.Add(time.Duration(w) * 7 * 24 * time.Hour)
		prev = take(t, withRegistry(at, loadReg(t, at, append(export, ' '), mp)), week(at, fmt.Sprint("w", w), nil), prev)
		got := findingsOf(prev, "MS-042", "")
		days := w * 7
		if days <= 30 && len(got) != 0 {
			t.Errorf("day %d: stale too early: %+v", days, got)
		}
		if days > 30 && (len(got) != 1 || !strings.Contains(got[0].Explanation.Raw(), "ghost")) {
			t.Errorf("day %d: want MS-042 for ghost, got %+v", days, got)
		}
	}
	if got := findingsOf(prev, "MS-042", ""); len(got) == 1 && strings.Contains(got[0].Explanation.Raw(), "retired") {
		t.Error("a disabled entry went stale")
	}
}

func TestRegistryNamesNeverMatch(t *testing.T) {
	a := idsOf("a", base())
	other := idsOf("b", base())
	// An entry named like the agent, one named like the host, one that
	// claims another agent's ID: none makes agent a known.
	export := exportOf(
		regEntry("claude-code", "active", ""),
		regEntry("a", "active", ""),
		regEntry("sam", "active", ""),
		regEntry("claims-b", "active", other.agent))
	s := take(t, withRegistry(t0, loadReg(t, t0, export, nil)), []Bundle{machine("a", base(), t0, "")}, nil)
	if registryOf(s, "a") != model.RegistryUnknown {
		t.Errorf("a renamed agent looked known: %v", registryOf(s, "a"))
	}
	if len(findingsOf(s, "MS-041", a.agent)) != 1 {
		t.Error("an agent matched only by name must raise MS-041")
	}
}

func TestRegistryMapProblemsListed(t *testing.T) {
	a := idsOf("a", base())
	export := exportOf(regEntry("agent-a", "active", ""), regEntry("old", "disabled", ""))
	for name, tc := range map[string]struct {
		line   string
		reason string
	}{
		"missing entry":  {fmt.Sprintf("%s = \"nothing\"", a.agent), NoticeMapMissing},
		"disabled entry": {fmt.Sprintf("%s = \"old\"", a.agent), NoticeMapDisabled},
		"key not an ID":  {`"sam" = "agent-a"`, NoticeMapInvalid},
		"not a name":     {fmt.Sprintf("%s = \"a b/c\"", a.agent), NoticeMapInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			s := take(t, withRegistry(t0, loadReg(t, t0, export, mapFile(tc.line))), []Bundle{machine("a", base(), t0, "")}, nil)
			if registryOf(s, "a") != model.RegistryUnknown {
				t.Error("a bad map line made the agent known")
			}
			if len(noticesOf(s, tc.reason)) != 1 {
				t.Errorf("want one %s notice, got %+v", tc.reason, s.Notices)
			}
		})
	}
	// A map line that works is not a notice.
	s := take(t, withRegistry(t0, loadReg(t, t0, export, mapFile(fmt.Sprintf("%s = \"agent-a\"", a.agent)))),
		[]Bundle{machine("a", base(), t0, "")}, nil)
	if registryOf(s, "a") != model.RegistryKnown || len(s.Notices) != 0 {
		t.Errorf("good map line: %v, notices %+v", registryOf(s, "a"), s.Notices)
	}
}

func TestRegistryNotCompared(t *testing.T) {
	s := take(t, opts(t0), week(t0, "", nil), nil)
	if len(findingsOf(s, "MS-041", "")) != 0 || len(findingsOf(s, "MS-042", "")) != 0 {
		t.Error("registry rules ran without a registry")
	}
	if len(noticesOf(s, NoticeRegistryOff)) != 1 || s.Registry != nil {
		t.Errorf("want the not-compared notice and no registry state: %+v %+v", s.Notices, s.Registry)
	}
	if registryOf(s, "a") != model.RegistryNotCompared {
		t.Errorf("agent registry %v", registryOf(s, "a"))
	}
}

func TestDisabledEntryRestartsItsClock(t *testing.T) {
	export := func(status string) []byte { return exportOf(regEntry("agent", status, "")) }
	at := t0
	s := take(t, withRegistry(at, loadReg(t, at, export("active"), nil)), oneLaptop(), nil)
	// Disabled for 40 days: never stale, and nothing is remembered about it.
	at = t0.Add(40 * 24 * time.Hour)
	s = take(t, withRegistry(at, loadReg(t, at, export("disabled"), nil)), []Bundle{machine("a", base(), at, "x")}, s)
	if len(findingsOf(s, "MS-042", "")) != 0 {
		t.Error("a disabled entry went stale")
	}
	// Enabled again: the clock starts then, so it is not stale at once.
	at = t0.Add(41 * 24 * time.Hour)
	s = take(t, withRegistry(at, loadReg(t, at, export("active"), nil)), []Bundle{machine("a", base(), at, "y")}, s)
	if len(findingsOf(s, "MS-042", "")) != 0 {
		t.Error("an entry enabled today was stale at once")
	}
}

func TestLoadRegistryRefusals(t *testing.T) {
	for name, export := range map[string]string{
		"not json":       `[`,
		"not a list":     `{"name":"x"}`,
		"duplicate name": `[{"name":"x"},{"name":"x"}]`,
	} {
		if _, err := LoadRegistry([]byte(export), t0, nil); !errors.Is(err, ErrRegistry) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LoadRegistry([]byte(`[]`), t0, []byte("schema = \"muster.registry-map/1.0\"\n[map]\n\"agt_000000000001\" = \"a\"\n\"agt_000000000001\" = \"b\"\n")); !errors.Is(err, ErrRegistry) {
		t.Errorf("a repeated map key must be refused: %v", err)
	}
	if _, err := LoadRegistry([]byte(`[]`), t0, []byte("[map]\n")); err == nil {
		t.Error("a map without a schema line was accepted")
	}
	if _, err := LoadRegistry([]byte(`[]`), t0, []byte("schema = \"muster.registry-map/1.0\"\nextra = 1\n[map]\n")); !errors.Is(err, ErrRegistry) {
		t.Errorf("an unknown top-level key must be refused: %v", err)
	}

	// Bad entries are ignored one by one and listed, never fatal.
	id := idsOf("a", base()).agent
	r, err := LoadRegistry([]byte(fmt.Sprintf(`[
	  {"owner":"nobody"},
	  {"name":"bad name!"},
	  {"name":"dup-key","name":"dup-key2"},
	  {"name":"good","attrs":{"muster_id":"x","muster_id":%q}},
	  {"name":"fine","attrs":{"muster_id":%q}},
	  {"name":"host-id","attrs":{"muster_id":"hst_000000000001"}}]`, string(id), string(id))), t0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Entries) != 3 || len(r.Problems) != 3 {
		t.Fatalf("entries %d problems %d: %+v", len(r.Entries), len(r.Problems), r)
	}
	for _, e := range r.Entries {
		switch e.Name {
		case "good":
			if e.MusterID != "" {
				t.Error("an ambiguous muster_id must not count")
			}
		case "fine":
			if e.MusterID != id {
				t.Error("a plain muster_id was lost")
			}
		case "host-id":
			if e.MusterID != "" {
				t.Error("a muster_id that is not an agent ID must not count")
			}
		}
	}
}

func TestOlderBundleRefused(t *testing.T) {
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	t1 := t0.Add(7 * 24 * time.Hour)
	s2 := take(t, opts(t1), week(t1, "w2", nil), s1)
	// Replaying week one's bundle for host a would roll its state back.
	if _, err := Take(opts(t1.Add(time.Hour)), []Bundle{machine("a", base(), t0, "")}, s2); !errors.Is(err, ErrInput) {
		t.Errorf("a replayed older bundle: %v", err)
	}
	// A bundle from another host that is older than this host's data is fine.
	if _, err := Take(opts(t1.Add(time.Hour)), []Bundle{machine("new", base(), t0, "")}, s2); err != nil {
		t.Errorf("an older bundle of a host with no data: %v", err)
	}
}

func TestFutureBundleRefused(t *testing.T) {
	late := machine("a", base(), t0.Add(48*time.Hour), "")
	if _, err := Take(opts(t0), []Bundle{late}, nil); !errors.Is(err, ErrInput) {
		t.Errorf("a bundle two days ahead of the clock: %v", err)
	}
	ok := machine("a", base(), t0.Add(2*time.Hour), "")
	if _, err := Take(opts(t0), []Bundle{ok}, nil); err != nil {
		t.Errorf("a host clock two hours fast: %v", err)
	}
}

func TestCoverageSumsFilesOfLiveHosts(t *testing.T) {
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	if c := s1.Coverage; c.FilesRead != 28 || c.FilesSkipped != 7 || c.FilesUnparsed != 0 || c.HostsCollected != 7 || c.HostsExpected != nil {
		t.Errorf("coverage %+v", c)
	}
	t31 := t0.Add(31 * 24 * time.Hour)
	o := opts(t31)
	o.Settings.ExpectedHosts = 7
	s2 := take(t, o, week(t31, "x", map[string]func(*spec){"e": nil}), s1)
	c := s2.Coverage
	if c.FilesRead != 24 || c.HostsCollected != 6 || len(c.StaleHosts) != 1 || c.Line() != "6 of 7 expected hosts collected" {
		t.Errorf("coverage with a stale host %+v (%s)", c, c.Line())
	}
	if d := mustCompare(s1, s2); d.Coverage == nil {
		t.Error("a coverage change is not in the diff")
	}
}

func FuzzDecodeSnapshot(f *testing.F) {
	s, err := Take(opts(t0), week(t0, "", nil), nil)
	if err != nil {
		f.Fatal(err)
	}
	b, _ := s.Encode()
	f.Add(b)
	f.Add([]byte(`{"schema":"muster.snapshot/9.0"}`))
	f.Add([]byte(`{"schema":"muster.snapshot/1.0","tenant":"acme","records":[null,1,{"kind":"agent"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Decode(data)
		if err != nil {
			return
		}
		if _, err := got.Encode(); err != nil {
			t.Errorf("a snapshot that decodes must encode: %v", err)
		}
		_ = compare(got, got)
	})
}

func FuzzParseAccepted(f *testing.F) {
	f.Add([]byte("schema = \"muster.accepted/1.0\"\n[[accept]]\nrule = \"MS-060\"\nsubject = \"skl_00000000beef\"\nreason = \"fine\"\nby = \"jo\"\ncreated = 2026-12-01\nexpires = 2026-12-20\n"))
	f.Add([]byte("schema = \"muster.accepted/1.0\"\naccept = 3\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		acc, err := ParseAccepted(data)
		if err != nil {
			return
		}
		for i := range acc {
			// Whatever the file says, validating it must not panic, and an
			// entry that validates names a rule, a target and a past or
			// present expiry window of at most the limit.
			if acc[i].validate(t0, 365) == "" {
				if acc[i].Rule == "" || acc[i].Expires == "" || (acc[i].Subject == "") == (acc[i].Match == nil) {
					t.Errorf("entry %+v validated", acc[i])
				}
			}
		}
	})
}

func FuzzLoadRegistry(f *testing.F) {
	f.Add(exportOf(regEntry("a", "active", idsOf("a", base()).agent)), mapFile())
	f.Add([]byte(`[{"name":"x","attrs":[]}]`), []byte(""))
	f.Fuzz(func(t *testing.T, export, mp []byte) {
		r, err := LoadRegistry(export, t0, mp)
		if err != nil {
			return
		}
		b, _ := json.Marshal(r.Entries)
		if len(b) == 0 {
			t.Error("no entries encoding")
		}
		for _, e := range r.Entries {
			if !registryName.MatchString(e.Name) {
				t.Errorf("an entry with name %q was kept", e.Name)
			}
		}
	})
}

func TestStaleBoundaries(t *testing.T) {
	// A host or a registry entry is stale only after more than 30 days.
	s1 := take(t, withRegistry(t0, loadReg(t, t0, exportOf(regEntry("ghost", "active", "")), nil)), week(t0, "", nil), nil)
	off := map[string]func(*spec){"e": nil}
	at30 := t0.Add(30 * 24 * time.Hour)
	o := withRegistry(at30, loadReg(t, at30, exportOf(regEntry("ghost", "active", "")), nil))
	s30 := take(t, o, week(at30, "x", off), s1)
	if len(s30.Coverage.StaleHosts) != 0 || len(findingsOf(s30, "MS-042", "")) != 0 {
		t.Errorf("30 days exactly is not stale: hosts %v, MS-042 %d", s30.Coverage.StaleHosts, len(findingsOf(s30, "MS-042", "")))
	}
	at31 := at30.Add(24 * time.Hour)
	o = withRegistry(at31, loadReg(t, at31, exportOf(regEntry("ghost", "active", "")), nil))
	s31 := take(t, o, week(at31, "y", off), s30)
	if len(s31.Coverage.StaleHosts) != 1 || len(findingsOf(s31, "MS-042", "")) != 1 {
		t.Errorf("31 days is stale: hosts %v, MS-042 %d", s31.Coverage.StaleHosts, len(findingsOf(s31, "MS-042", "")))
	}
}

func TestSnapshotWithRegistryMatchesSchema(t *testing.T) {
	a := idsOf("a", base())
	export := exportOf(regEntry("agent-a", "active", ""), regEntry("old", "disabled", ""))
	mp := mapFile(fmt.Sprintf("%s = \"nothing\"", a.agent))
	acc := acceptFile(t, entry("MS-060", subject(idsOf("a", base()).skill), "2026-12-01", "2026-12-20"), entry("MS-999", subject(a.agent), "2026-12-01", "2026-12-20"))
	o := withRegistry(t0, loadReg(t, t0, export, mp))
	o.Accepted = acc
	b, err := take(t, o, oneLaptop(), nil).Encode()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"registry", "notices"} {
		if len(doc[k]) == 0 {
			t.Fatalf("no %s in the snapshot", k)
		}
	}
	doc["records"], doc["findings"] = json.RawMessage("[]"), json.RawMessage("[]")
	top, _ := json.Marshal(doc)
	if err := schema(t, "snapshot.schema.json").Validate(top); err != nil {
		t.Error(err)
	}
}
