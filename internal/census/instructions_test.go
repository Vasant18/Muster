package census

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/model"
)

// steeringBundle is a repository bundle of instruction files, path to text.
func steeringBundle(at time.Time, repo string, files map[string]string) Bundle {
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	b := Bundle{Name: repo, SHA256: sum(repo + at.String()), Repo: repo, CollectedAt: at}
	for path, text := range files {
		id := model.SourceID("acme", sum(text))
		b.Records = append(b.Records, &model.Source{
			Common: model.Common{ID: id, Kind: model.KindSource, Tenant: "acme", Confidence: model.Declared,
				Evidence: []model.Evidence{{Source: id, Path: model.T(path)}}},
			Path: model.T(path), SHA256: sum(text), Collector: "repo", Format: "instructions", Parse: model.ParseOK})
	}
	return b
}

func TestInstructionDriftFromASnapshotWithoutTheListing(t *testing.T) {
	week := func(n int) time.Time { return t0.Add(time.Duration(n) * 24 * time.Hour) }
	drifts := func(s *Snapshot) int { return len(findingsOf(s, "MS-061", "")) }
	first := take(t, opts(week(0)), []Bundle{steeringBundle(week(0), "widgets", map[string]string{"CLAUDE.md": "a", "AGENTS.md": "b"})}, nil)
	if first.Inputs[0].Instructions == nil {
		t.Fatal("the snapshot lists no instruction files")
	}
	first.Schema = schemaWithoutInstructionFiles
	first.Inputs[0].Instructions = nil

	// The repository is not scanned for a week: the listing must survive being carried.
	quiet := take(t, opts(week(1)), []Bundle{steeringBundle(week(1), "other", nil)}, first)
	changed := []Bundle{steeringBundle(week(2), "widgets", map[string]string{"CLAUDE.md": "b", "AGENTS.md": "b"})}
	for name, previous := range map[string]*Snapshot{"old": first, "carried": quiet} {
		if got := drifts(take(t, opts(week(2)), changed, previous)); got != 1 {
			t.Errorf("%s snapshot: %d findings, want 1", name, got)
		}
	}
}

// A host that was stale has no records in the last snapshot, only its listing.
func TestAStaleHostsChangedInstructionFileIsStillDrift(t *testing.T) {
	week := func(n int) time.Time { return t0.Add(time.Duration(n) * 7 * 24 * time.Hour) }
	first := take(t, opts(week(0)), []Bundle{steeringBundle(week(0), "widgets", map[string]string{"CLAUDE.md": "a"})}, nil)
	away := take(t, opts(week(6)), nil, first)
	if len(away.Records) != 0 || len(away.Inputs) != 1 || !away.Inputs[0].Stale || away.Inputs[0].Instructions == nil {
		t.Fatalf("not a stale host with a listing: %+v", away.Inputs)
	}
	back := take(t, opts(week(7)), []Bundle{steeringBundle(week(7), "widgets", map[string]string{"CLAUDE.md": "b"})}, away)
	if got := len(findingsOf(back, "MS-061", "")); got != 1 {
		t.Errorf("%d findings, want 1", got)
	}
}
