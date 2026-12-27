package census

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/repo"
)

const hostileWorkflow = `on:
  issue_comment:
    types: [created]
permissions:
  contents: write
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
`

func repoBundle(t *testing.T, name, workflow string, at time.Time) Bundle {
	t.Helper()
	scan := repo.Scan(repo.Input{Tenant: tn, Repo: name,
		Files: []repo.File{{Path: ".github/workflows/triage.yml", Data: []byte(workflow)}}})
	sum := sha256.Sum256([]byte(name + at.String() + workflow))
	return Bundle{Name: "acme-" + name, SHA256: hex.EncodeToString(sum[:]), Repo: name, CollectedAt: at,
		Records: scan.Records, Notes: scan.Notes, FilesRead: 1, Collectors: map[string]string{"repo": repo.Version}}
}

func ciAgents(s *Snapshot) []*model.Agent {
	var out []*model.Agent
	for _, r := range s.Records {
		if a, ok := r.(*model.Agent); ok && a.AgentKind == model.CIAgent {
			out = append(out, a)
		}
	}
	return out
}

func rulesOn(s *Snapshot, id model.ID) []string {
	var out []string
	for _, f := range s.Findings {
		if f.Subject == id {
			out = append(out, f.Rule)
		}
	}
	slices.Sort(out)
	return out
}

func repoInput(t *testing.T, s *Snapshot, name string) Input {
	t.Helper()
	for _, in := range s.Inputs {
		if in.Repo == name {
			return in
		}
	}
	t.Fatalf("no input for repository %s: %+v", name, s.Inputs)
	return Input{}
}

func TestRepoBundleJoinsTheCensus(t *testing.T) {
	bs := append(week(t0, "", nil), repoBundle(t, "widgets", hostileWorkflow, t0))
	s := take(t, opts(t0), bs, nil)

	agents := ciAgents(s)
	if len(agents) != 1 || agents[0].Host != "" || agents[0].Name.Raw() != ".github/workflows/triage.yml#triage" {
		t.Fatalf("ci agents: %+v", agents)
	}
	if got := rulesOn(s, agents[0].ID); !slices.Contains(got, "MS-070") {
		t.Errorf("findings on the workflow: %v", got)
	}
	in := repoInput(t, s, "widgets")
	if in.Host.Kind() != model.KindHost || in.Refused != 0 || !slices.Contains(in.Records, agents[0].ID) {
		t.Errorf("input: %+v (notices %+v)", in, s.Notices)
	}
	if s.Coverage.HostsCollected != 7 || s.Coverage.ReposScanned != 1 || len(s.Coverage.StaleHosts) != 0 {
		t.Errorf("coverage: %+v", s.Coverage)
	}
	b, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(b); err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	doc["records"], doc["findings"] = json.RawMessage("[]"), json.RawMessage("[]")
	top, _ := json.Marshal(doc)
	if err := schema(t, "snapshot.schema.json").Validate(top); err != nil {
		t.Error(err)
	}
}

func TestRepoBundleCannotCarryOtherRecords(t *testing.T) {
	forged := repoBundle(t, "widgets", hostileWorkflow, t0)
	other := repoBundle(t, "gadgets", hostileWorkflow, t0)
	onHost := idsOf("b", base())
	s0 := take(t, opts(t0), week(t0, "", nil), nil)
	added := []model.Record{s0.index()[onHost.agent], s0.index()[onHost.perm]}
	for _, r := range other.Records {
		if r.RecordKind() == model.KindAgent {
			added = append(added, r)
		}
	}
	forged.Records = append(forged.Records, added...)

	s := take(t, opts(t0), []Bundle{forged}, nil)
	if in := repoInput(t, s, "widgets"); in.Refused != len(added) {
		t.Errorf("want %d refused, got %d: %+v", len(added), in.Refused, s.Notices)
	}
	if got := ciAgents(s); len(got) != 1 {
		t.Errorf("ci agents: %+v", got)
	}

	s = take(t, opts(t0), append(week(t0, "", nil), forged), nil)
	for _, id := range []model.ID{onHost.agent, onHost.perm} {
		if fs := FieldChanges(s0.index()[id], s.index()[id]); len(fs) != 0 {
			t.Errorf("%s was changed by a repo bundle: %+v", id, fs)
		}
	}
}

func TestHostBundleCannotClaimARepositoryAgent(t *testing.T) {
	bs := week(t0, "", nil)
	for _, r := range repoBundle(t, "widgets", hostileWorkflow, t0).Records {
		if r.RecordKind() == model.KindAgent {
			bs[0].Records = append(bs[0].Records, r)
		}
	}
	s := take(t, opts(t0), bs, nil)
	if got := ciAgents(s); len(got) != 0 {
		t.Errorf("a host bundle added a ci agent: %+v", got)
	}
}

func TestRepoBundleWithAHostIsBadInput(t *testing.T) {
	b := repoBundle(t, "widgets", hostileWorkflow, t0)
	b.Host = week(t0, "", nil)[0].Host
	if _, err := Take(opts(t0), []Bundle{b}, nil); err == nil {
		t.Error("a repo bundle that names a host was taken")
	}
}

func TestRepoIsCarriedThenStale(t *testing.T) {
	s1 := take(t, opts(t0), append(week(t0, "", nil), repoBundle(t, "widgets", hostileWorkflow, t0)), nil)

	t1 := t0.Add(7 * 24 * time.Hour)
	s2 := take(t, opts(t1), week(t1, "w2", nil), s1)
	if in := repoInput(t, s2, "widgets"); !in.Carried || in.Stale || len(ciAgents(s2)) != 1 {
		t.Errorf("after a week: %+v", in)
	}

	t2 := t0.Add(31 * 24 * time.Hour)
	s3 := take(t, opts(t2), week(t2, "w3", nil), s2)
	if in := repoInput(t, s3, "widgets"); !in.Stale || len(ciAgents(s3)) != 0 {
		t.Errorf("after a month: %+v", in)
	}
	c := s3.Coverage
	if c.ReposScanned != 0 || !slices.Equal(c.StaleRepos, []string{"widgets"}) || len(c.StaleHosts) != 0 {
		t.Errorf("coverage: %+v", c)
	}
}

func TestRepoAuthorsOwnOnlyTheirRepositorysAgents(t *testing.T) {
	a, b := repoBundle(t, "widgets", hostileWorkflow, t0), repoBundle(t, "gadgets", hostileWorkflow+"\n", t0)
	a.Authors = []analysis.Commit{{Email: "alice@example.com", Files: []string{".github/workflows/triage.yml"}, Count: 2},
		{Email: "carol@example.com", Files: []string{".github/workflows/triage.yml"}}}
	b.Authors = []analysis.Commit{{Email: "bob@example.com", Files: []string{".github/workflows/triage.yml"}, Count: 9}}
	s := take(t, opts(t0), []Bundle{a, b}, nil)

	got := map[model.ID]string{}
	for _, r := range s.Records {
		if o, ok := r.(*model.Owner); ok {
			got[o.ID] = o.Principal.Raw()
		}
	}
	for name, want := range map[string]string{"widgets": "account:alice@example.com", "gadgets": "account:bob@example.com"} {
		in := repoInput(t, s, name)
		for _, ag := range ciAgents(s) {
			if slices.Contains(in.Records, ag.ID) && got[ag.Owner] != want {
				t.Errorf("%s: owner %q, want %q", name, got[ag.Owner], want)
			}
		}
	}
}
