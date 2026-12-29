package ingest_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/cloud"
	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/redact"
)

const awsAccount = "123456789012"

func awsImport(t *testing.T, exported time.Time) *cloud.Import {
	t.Helper()
	kinds := []cloud.Kind{cloud.AWSAgents, cloud.AWSAgentAliases, cloud.AWSActionGroups, cloud.AWSAgentKBs, cloud.AWSAgentCollabs, cloud.AWSRuntimes,
		cloud.AWSGateways, cloud.AWSGatewayTargets, cloud.AWSLambdaFunctions, cloud.AWSRoles, cloud.AWSTags, cloud.AWSEvents}
	var files []cloud.File
	for _, k := range kinds {
		b, err := os.ReadFile(filepath.Join("..", "cloud", "testdata", "aws", string(k)+".json"))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, cloud.File{Name: string(k) + ".json", Kind: k, ModTime: exported,
			Data: []byte(strings.ReplaceAll(string(b), "@SECRET@", "ghp_"+strings.Repeat("aB3dE5gH7j", 3)+"k9LmN1"))})
	}
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := redact.Default()
	if err != nil {
		t.Fatal(err)
	}
	key, err := redact.NewKey([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	imp, _, err := cloud.Read(files, cloud.Options{Tenant: tenant, Provider: cloud.AWS, Account: awsAccount, ExportedAt: exported, Now: exported,
		Catalog: cat, Engine: eng, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	return imp
}

// variant copies an import with the agents the filter keeps.
func variant(imp *cloud.Import, at time.Time, partial bool, keep func(i int, a cloud.Agent) bool) *cloud.Import {
	c := *imp
	c.ExportedAt, c.Partial = at, partial
	c.Rows.Agents = nil
	for i, a := range imp.Rows.Agents {
		if keep(i, a) {
			c.Rows.Agents = append(c.Rows.Agents, a)
		}
	}
	return &c
}

func stored(imp *cloud.Import) ingest.CloudImport {
	sum := sha256.Sum256([]byte(imp.ExportedAt.String() + string(rune(len(imp.Rows.Agents))) + strings.Join(cloud.Locations(imp), ",") + string(rune(btoi(imp.Partial)))))
	return ingest.CloudImport{Name: imp.ExportedAt.Format("20060102T150405Z") + "-aws.json.gz", SHA256: hex.EncodeToString(sum[:]), Imp: imp}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func cloudOpts(t *testing.T) ingest.Options {
	t.Helper()
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return ingest.Options{Tenant: tenant, Catalog: cat}
}

func cloudAgentsOf(b census.Bundle) map[string]*model.Agent {
	out := map[string]*model.Agent{}
	for _, r := range b.Records {
		if a, ok := r.(*model.Agent); ok {
			out[a.Modes[model.ModeCloudResource].Raw()] = a
		}
	}
	return out
}

func hasReason(b census.Bundle, reason string) bool {
	return slices.ContainsFunc(b.Notices, func(n census.Notice) bool { return n.Reason == reason })
}

func TestCloudPartialNeverProvesAbsence(t *testing.T) {
	full := awsImport(t, at)
	all := len(full.Rows.Agents)
	if all < 3 {
		t.Fatalf("fixture has %d agents", all)
	}
	partial := variant(full, at.Add(24*time.Hour), true, func(i int, _ cloud.Agent) bool { return i%2 == 0 })
	b, err := ingest.Cloud(cloudOpts(t), []ingest.CloudImport{stored(partial), stored(full)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := cloudAgentsOf(b)
	if len(got) != len(cloudAgentsOf(mustCloud(t, full))) {
		t.Errorf("a partial import removed agents: %d of %d kept", len(got), len(cloudAgentsOf(mustCloud(t, full))))
	}
	carried := 0
	for _, a := range got {
		if a.Modes[model.ModeCloudCarried].Raw() == "true" {
			carried++
		}
	}
	if carried == 0 {
		t.Error("no agent was marked carried")
	}
	if !hasReason(b, census.NoticeCloudPartial) {
		t.Error("a partial import gave no notice")
	}
	have := map[model.ID]bool{}
	for _, r := range b.Records {
		if src, ok := r.(*model.Source); ok {
			have[src.ID] = true
		}
	}
	for _, r := range b.Records {
		for _, e := range r.Rec().Evidence {
			if e.Source != "" && !have[e.Source] {
				t.Fatalf("a record points at a file of an older import that the bundle does not list: %s", e.Source)
			}
		}
	}
	// With no earlier complete import nothing is carried, and the notice says so.
	alone, err := ingest.Cloud(cloudOpts(t), []ingest.CloudImport{stored(partial)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cloudAgentsOf(alone)) >= len(got) || !hasReason(alone, census.NoticeCloudPartial) {
		t.Errorf("a partial import alone gave %d agents and notice %v", len(cloudAgentsOf(alone)), hasReason(alone, census.NoticeCloudPartial))
	}
}

func mustCloud(t *testing.T, imps ...*cloud.Import) census.Bundle {
	t.Helper()
	var cs []ingest.CloudImport
	for _, i := range imps {
		cs = append(cs, stored(i))
	}
	b, err := ingest.Cloud(cloudOpts(t), cs, nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCloudNewestCompleteImportDecides(t *testing.T) {
	full := awsImport(t, at)
	newer := variant(full, at.Add(24*time.Hour), false, func(i int, _ cloud.Agent) bool { return i%2 == 0 })
	b := mustCloud(t, full, newer)
	if got, want := len(cloudAgentsOf(b)), len(cloudAgentsOf(mustCloud(t, newer))); got != want {
		t.Errorf("a complete import did not replace the older one: %d agents, want %d", got, want)
	}
	if !b.CollectedAt.Equal(newer.ExportedAt) {
		t.Errorf("collected at %s", b.CollectedAt)
	}
}

func TestCloudUncoveredLocationKeepsAgents(t *testing.T) {
	full := awsImport(t, at)
	w := *full
	west := &w
	rows := slices.Clone(full.Rows.Agents)
	for i := range rows {
		if i%2 == 1 {
			rows[i].Location = "eu-west-1"
		}
	}
	west.Rows.Agents = rows
	west.Locations = nil
	// A newer complete import of one place only.
	east := variant(west, at.Add(24*time.Hour), false, func(_ int, a cloud.Agent) bool { return a.Location != "eu-west-1" })
	east.Locations = []string{rows[0].Location}
	b := mustCloud(t, west, east)
	got := cloudAgentsOf(b)
	for _, a := range rows {
		if _, ok := got[a.Resource]; !ok {
			t.Errorf("%s (%s) was dropped by an import that does not cover its place", a.Resource, a.Location)
		}
	}
	// The old place is read from the old import: no agent of the new import's place that the new import lacks.
	gone := variant(west, at.Add(48*time.Hour), false, func(i int, a cloud.Agent) bool { return a.Location != "eu-west-1" && i != 0 })
	gone.Locations = []string{rows[0].Location}
	b = mustCloud(t, west, gone)
	if _, ok := cloudAgentsOf(b)[rows[0].Resource]; ok {
		t.Error("an agent absent from the newest complete import of its place stayed")
	}
}

func TestCloudRefusesOtherTenantAndAccount(t *testing.T) {
	imp := awsImport(t, at)
	other := *imp
	other.Tenant = "other"
	if _, err := ingest.Cloud(cloudOpts(t), []ingest.CloudImport{stored(&other)}, nil); !errors.Is(err, ingest.ErrRefused) {
		t.Errorf("an import of another tenant: %v", err)
	}
	acct := *imp
	acct.Account = "999999999999"
	if _, err := ingest.Cloud(cloudOpts(t), []ingest.CloudImport{stored(imp), stored(&acct)}, nil); !errors.Is(err, ingest.ErrRefused) {
		t.Errorf("imports of two accounts: %v", err)
	}
	if _, err := ingest.Cloud(cloudOpts(t), nil, nil); !errors.Is(err, ingest.ErrRefused) {
		t.Errorf("no import: %v", err)
	}
}

func TestCloudBundleDoesNotDependOnOrder(t *testing.T) {
	full := awsImport(t, at)
	partial := variant(full, at.Add(24*time.Hour), true, func(i int, _ cloud.Agent) bool { return i%2 == 0 })
	a, err := ingest.Cloud(cloudOpts(t), []ingest.CloudImport{stored(partial), stored(full)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ingest.Cloud(cloudOpts(t), []ingest.CloudImport{stored(full), stored(partial)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != b.Name || a.SHA256 != b.SHA256 || len(a.Records) != len(b.Records) || !a.CollectedAt.Equal(b.CollectedAt) {
		t.Fatalf("the order of imports changed the bundle")
	}
	for i := range a.Records {
		if a.Records[i].RecordID() != b.Records[i].RecordID() {
			t.Fatalf("record %d differs", i)
		}
	}
}

func TestCloudNeededKeepsWhatACensusReadsFrom(t *testing.T) {
	base := awsImport(t, at)
	all := func(int, cloud.Agent) bool { return true }
	oldComplete := stored(variant(base, at.Add(-48*time.Hour), false, all))
	complete := stored(variant(base, at, false, all))
	p1 := stored(variant(base, at.Add(24*time.Hour), true, all))
	p2 := stored(variant(base, at.Add(48*time.Hour), true, all))
	names := func(c []ingest.CloudImport) []string {
		var out []string
		for _, x := range c {
			out = append(out, x.SHA256)
		}
		slices.Sort(out)
		return out
	}
	// Partial imports newer than the last complete one are all needed, and the complete one; older ones are not.
	got := ingest.Needed([]ingest.CloudImport{oldComplete, p1, complete, p2})
	if want := names([]ingest.CloudImport{complete, p1, p2}); !slices.Equal(names(got), want) {
		t.Errorf("kept %d imports, want the complete one and the two partial ones", len(got))
	}
	// A newer complete import makes everything older unneeded.
	newest := stored(variant(base, at.Add(72*time.Hour), false, all))
	if got := ingest.Needed([]ingest.CloudImport{oldComplete, p1, complete, p2, newest}); len(got) != 1 || got[0].SHA256 != newest.SHA256 {
		t.Errorf("kept %d imports beside a newer complete one", len(got))
	}
	if got := ingest.Needed(nil); len(got) != 0 {
		t.Errorf("kept %d of nothing", len(got))
	}
}
