package main

import (
	"cmp"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/brand"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/export"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/store"
	"github.com/Vasant18/muster/internal/tenant"
)

const reportFormats = "html,md,json,csv"

// clientFormat is the extra format that writes the client report; it is not
// in the default set.
const clientFormat = "client"

// stored is a tenant opened to read its censuses.
type stored struct {
	tenant *tenant.Tenant
	store  *store.Store
	names  []string // oldest first
}

// withSnapshots runs f on the tenant's censuses; there is at least one.
func (a *app) withSnapshots(slug string, f func(stored) int) int {
	h, err := a.home()
	if err != nil {
		return a.fail("MUSTER_HOME", err)
	}
	defer h.Close()
	t, code := a.openTenant(h, slug)
	if code != exitOK {
		return code
	}
	defer t.Close()
	root, err := t.Sub("snapshots")
	if err != nil {
		return a.fail("snapshots", err)
	}
	defer root.Close()
	st := store.New(root, t.Slug)
	names, err := st.List()
	if err != nil {
		return a.fail("snapshots", err)
	}
	if len(names) == 0 {
		a.say("no snapshot; run muster census first")
		return exitRefused
	}
	return f(stored{t, st, names})
}

func (a *app) readCensus(s stored, name string) (*census.Snapshot, int) {
	data, err := s.store.Read(name)
	var snap *census.Snapshot
	if err == nil {
		snap, err = census.Decode(data)
	}
	if err == nil && snap.Tenant != s.tenant.Slug {
		err = errors.New("the snapshot belongs to another tenant")
	}
	if err != nil {
		return nil, a.unreadable(name, err)
	}
	return snap, exitOK
}

func (a *app) diffCmd(args []string) int {
	flags := flag.NewFlagSet("diff", flag.ContinueOnError)
	slug := flags.String("tenant", "", "")
	asJSON := flags.Bool("json", false, "")
	out := flags.String("out", "", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) > 2 {
		return a.usage("diff")
	}
	return a.withSnapshots(*slug, func(s stored) int {
		latest := s.names[len(s.names)-1]
		switch len(rest) {
		case 0:
			if len(s.names) < 2 {
				a.say("there is only one snapshot; run muster census again later to compare")
				return exitRefused
			}
			rest = []string{s.names[len(s.names)-2], latest}
		case 1:
			rest = append(rest, latest)
		}
		old, code := a.readCensus(s, rest[0])
		if code != exitOK {
			return code
		}
		new, code := a.readCensus(s, rest[1])
		if code != exitOK {
			return code
		}
		d, err := census.Compare(old, new)
		if err != nil {
			return a.unreadable("diff", err)
		}
		var data []byte
		if *asJSON {
			data, err = encodeJSON(struct {
				Tenant string    `json:"tenant"`
				From   time.Time `json:"from"`
				To     time.Time `json:"to"`
				census.Diff
			}{s.tenant.Slug, old.TakenAt, new.TakenAt, d})
			if err != nil {
				return a.internal(err)
			}
		} else {
			set, err := s.tenant.Settings(toml.Unmarshal)
			if err != nil {
				return a.unreadable("tenant.toml", err)
			}
			data = report.DiffMarkdown(s.tenant.Slug, model.T(set.Name), reportDiff(old, new, d))
		}
		if *out == "" {
			a.stdout.Write(data)
			return exitOK
		}
		if err := replaceFile(*out, data); err != nil {
			return a.fail(*out, err)
		}
		return exitOK
	})
}

// replaceFile writes through a new file, so a link at path is not followed.
func replaceFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".muster-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (a *app) reportCmd(args []string) int {
	flags := flag.NewFlagSet("report", flag.ContinueOnError)
	slug := flags.String("tenant", "", "")
	format := flags.String("format", reportFormats, "")
	var failOn threshold
	flags.Var(&failOn, "fail-on", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) != 0 {
		return a.usage("report")
	}
	want := map[string]bool{}
	for f := range strings.SplitSeq(*format, ",") {
		if !slices.Contains(strings.Split(reportFormats, ","), f) && f != clientFormat {
			return a.usage("report")
		}
		want[f] = true
	}
	return a.withSnapshots(*slug, func(s stored) int {
		latest, code := a.readCensus(s, s.names[len(s.names)-1])
		if code != exitOK {
			return code
		}
		var previous *census.Snapshot
		if len(s.names) > 1 {
			if previous, code = a.readCensus(s, s.names[len(s.names)-2]); code != exitOK {
				return code
			}
		}
		set, err := s.tenant.Settings(toml.Unmarshal)
		if err != nil {
			return a.unreadable("tenant.toml", err)
		}
		cat, err := catalog.Builtin()
		if err != nil {
			return a.internal(err)
		}
		var branding report.Branding
		if want[clientFormat] {
			branding = a.branding(s.tenant, set)
		}
		files, err := renderReport(want, reportSnapshot(latest, set.Name), previous, latest, cat, branding)
		if err != nil {
			return a.internal(err)
		}
		if code := a.writeReports(s.tenant, latest.TakenAt, files); code != exitOK {
			return code
		}
		return failOn.code(latest.Findings)
	})
}

// renderReport gives the report files of the wanted formats by name.
func renderReport(want map[string]bool, s report.Snapshot, previous, latest *census.Snapshot,
	cat *catalog.Catalog, branding report.Branding) (map[string][]byte, error) {
	var diff *report.Diff
	if previous != nil {
		d, err := census.Compare(previous, latest)
		if err != nil {
			return nil, err
		}
		rd := reportDiff(previous, latest, d)
		diff = &rd
	}
	files := map[string][]byte{}
	if want["html"] {
		files["report.html"] = report.HTML(s, diff, cat)
	}
	if want["md"] {
		files["report.md"] = report.Markdown(s, diff, cat)
		if diff != nil {
			files["diff.md"] = report.DiffMarkdown(s.Tenant, s.Org, *diff)
		}
	}
	if want["json"] {
		data, err := report.CensusJSON(s, cat)
		if err != nil {
			return nil, err
		}
		files["census.json"] = data
	}
	if want["csv"] {
		files["audit.csv"] = report.AuditCSV(s, cat)
	}
	if want[clientFormat] {
		files["client-report.html"] = report.ClientHTML(s, diff, cat, branding)
		files["client-report.md"] = report.ClientMarkdown(s, diff, cat, branding)
	}
	return files, nil
}

// branding is the MSP's name and its checked logo. A logo that cannot be
// used is named on stderr and the report is made without it.
func (a *app) branding(t *tenant.Tenant, set tenant.Settings) report.Branding {
	b := report.Branding{}
	if set.MSPName != "" {
		b.Name = model.T(set.MSPName)
	}
	if set.MSPLogo == "" {
		return b
	}
	logo, reason, detail := readLogo(t, set.MSPLogo)
	if reason != "" {
		a.say("logo not used: " + reason + detail)
		b.LogoRefusal = reason
		return b
	}
	b.Logo = logo
	return b
}

// readLogo reads the logo through the tenant's confined reader and checks it
// as an image. The reason is a code from brand; detail is the tenant's own
// reason in brackets when it adds to it.
func readLogo(t *tenant.Tenant, path string) (logo brand.Logo, reason, detail string) {
	data, err := t.ReadFile(path, brand.MaxFileBytes)
	if err == nil {
		if logo, err = brand.Check(data); err == nil {
			return logo, "", ""
		}
	}
	var checked *brand.Refusal
	var refused *tenant.RefusedError
	switch {
	case errors.As(err, &checked):
		return brand.Logo{}, checked.Reason, ""
	case errors.As(err, &refused):
		detail = " (" + refused.Reason + ")"
		switch refused.Reason {
		case tenant.ReasonOutside:
			return brand.Logo{}, brand.ReasonOutside, ""
		case tenant.ReasonLink, tenant.ReasonHardLink:
			return brand.Logo{}, brand.ReasonLink, ""
		case tenant.ReasonTooLarge:
			return brand.Logo{}, brand.ReasonTooLarge, ""
		}
		return brand.Logo{}, brand.ReasonUnreadable, detail
	case errors.Is(err, fs.ErrNotExist):
		return brand.Logo{}, brand.ReasonMissing, ""
	}
	return brand.Logo{}, brand.ReasonUnreadable, ""
}

// writeReports puts the files in reports/<census time>/ and prints their paths.
func (a *app) writeReports(t *tenant.Tenant, takenAt time.Time, files map[string][]byte) int {
	dir := "reports/" + takenAt.UTC().Format("20060102T150405Z")
	for _, d := range []string{"reports", dir} {
		root, err := t.Sub(d)
		if err != nil {
			return a.fail(d, err)
		}
		root.Close()
	}
	home, err := a.homeDir()
	if err != nil {
		return a.fail("MUSTER_HOME", err)
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := t.WriteFile(dir+"/"+name, files[name]); err != nil {
			return a.fail(dir+"/"+name, err)
		}
		fmt.Fprintln(a.stdout, term(filepath.Join(home, "tenants", t.Slug, filepath.FromSlash(dir), name)))
	}
	return exitOK
}

func (a *app) exportCmd(args []string) int {
	if _, ok := findingsExports[exportKind(args)]; ok {
		return a.exportFindings(args)
	}
	flags := flag.NewFlagSet("export", flag.ContinueOnError)
	slug := flags.String("tenant", "", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) != 1 || rest[0] != "agentshield-plan" && rest[0] != "veil-policy" {
		return a.usage("export")
	}
	return a.withSnapshots(*slug, func(s stored) int {
		latest, code := a.readCensus(s, s.names[len(s.names)-1])
		if code != exitOK {
			return code
		}
		set, err := s.tenant.Settings(toml.Unmarshal)
		if err != nil {
			return a.unreadable("tenant.toml", err)
		}
		cat, err := catalog.Builtin()
		if err != nil {
			return a.internal(err)
		}
		snap := reportSnapshot(latest, set.Name)
		if rest[0] == "veil-policy" {
			seed := export.VeilSeed(snap, cat)
			return a.writeReports(s.tenant, latest.TakenAt, map[string][]byte{export.VeilPolicyFile: seed.Policy, export.VeilAuthzFile: seed.Authz})
		}
		plan := export.Plan(snap, cat)
		return a.writeReports(s.tenant, latest.TakenAt, map[string][]byte{"agentshield-plan.sh": plan})
	})
}

// reportSnapshot is a census in the renderers' terms.
func reportSnapshot(s *census.Snapshot, org string) report.Snapshot {
	out := report.Snapshot{Tenant: s.Tenant, Org: model.T(org), TakenAt: s.TakenAt, Muster: s.Muster,
		CatalogVersion: s.Versions.Catalog, Collectors: s.Versions.Collectors, Records: s.Records, Findings: s.Findings,
		Coverage: reportCoverage(s.Coverage), Registry: reportRegistry(s), Notices: reportNotices(s)}
	agents := agentIDs(s)
	for _, in := range s.Inputs {
		b := report.Bundle{Tenant: s.Tenant, Name: model.T(in.Bundle), SHA256: in.SHA256,
			Host: in.Host, CollectedAt: in.CollectedAt, Repo: model.T(in.Repo), SaaS: model.T(in.SaaS), LowCode: model.T(in.LowCode), Network: model.T(in.Network)}
		if in.Cloud != nil {
			b.Cloud = model.T(in.Cloud.Provider + ":" + in.Cloud.Account)
		}
		if in.Repo != "" || in.SaaS != "" || in.LowCode != "" || in.Network != "" || in.Cloud != nil {
			for _, id := range in.Records {
				if agents[id] {
					b.Agents = append(b.Agents, id)
				}
			}
		}
		out.Inputs = append(out.Inputs, b)
	}
	for _, x := range s.Scores {
		sc := analysis.Score{Agent: x.Subject, Value: x.Score}
		for _, p := range x.Parts {
			sc.Parts = append(sc.Parts, analysis.Part{Finding: p.Finding, Rule: p.Rule, Points: p.Points})
		}
		for _, m := range x.Modifiers {
			sc.Modifiers = append(sc.Modifiers, analysis.Modifier{Name: m.Name, Factor: m.Factor})
		}
		out.Scores = append(out.Scores, sc)
	}
	return out
}

// reportNotices passes on what a SaaS import says about its own limits.
func reportNotices(s *census.Snapshot) []report.Notice {
	var out []report.Notice
	for _, n := range s.Notices {
		if strings.HasPrefix(n.Reason, "saas-") || strings.HasPrefix(n.Reason, "lowcode-") || strings.HasPrefix(n.Reason, "network-") || strings.HasPrefix(n.Reason, "cloud-") {
			out = append(out, report.Notice{Reason: n.Reason, Scope: n.Name, Message: n.Message})
		}
	}
	slices.SortFunc(out, func(a, b report.Notice) int {
		return cmp.Or(cmp.Compare(a.Scope.Raw(), b.Scope.Raw()), cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.Message, b.Message))
	})
	return out
}

func reportCoverage(c census.Coverage) report.Coverage {
	out := report.Coverage{HostsCollected: c.HostsCollected, FilesRead: c.FilesRead, FilesSkipped: c.FilesSkipped,
		FilesUnparsed: c.FilesUnparsed, StaleHosts: c.StaleHosts, ReposScanned: c.ReposScanned,
		StaleRepos: model.Texts(c.StaleRepos...), SaaSAccounts: c.SaaSAccounts, StaleSaaS: model.Texts(c.StaleSaaS...),
		LowCodeAccounts: c.LowCodeAccounts, StaleLowCode: model.Texts(c.StaleLowCode...),
		NetworkSources: c.NetworkSources, StaleNetwork: model.Texts(c.StaleNetwork...),
		CloudAccounts: c.CloudAccounts, StaleCloud: model.Texts(c.StaleCloud...)}
	if c.HostsExpected != nil {
		out.HostsExpected = *c.HostsExpected
	}
	return out
}

func agentIDs(s *census.Snapshot) map[model.ID]bool {
	out := map[model.ID]bool{}
	for _, r := range s.Records {
		if r.RecordKind() == model.KindAgent {
			out[r.RecordID()] = true
		}
	}
	return out
}

// repoAgents names the repository of each agent read from one.
func repoAgents(snapshots ...*census.Snapshot) map[model.ID]model.Text {
	out := map[model.ID]model.Text{}
	for _, s := range snapshots {
		agents := agentIDs(s)
		for _, in := range s.Inputs {
			if in.Repo == "" {
				continue
			}
			for _, id := range in.Records {
				if agents[id] {
					out[id] = model.T(in.Repo)
				}
			}
		}
	}
	return out
}

// saasAgents names the SaaS account of each agent read from one.
func saasAgents(snapshots ...*census.Snapshot) map[model.ID]model.Text {
	out := map[model.ID]model.Text{}
	for _, s := range snapshots {
		agents := agentIDs(s)
		for _, in := range s.Inputs {
			for _, id := range in.Records {
				if in.SaaS != "" && agents[id] {
					out[id] = model.T(in.SaaS)
				}
			}
		}
	}
	return out
}

// lowcodeAgents names the low-code account of each agent read from one.
func lowcodeAgents(snapshots ...*census.Snapshot) map[model.ID]model.Text {
	out := map[model.ID]model.Text{}
	for _, s := range snapshots {
		agents := agentIDs(s)
		for _, in := range s.Inputs {
			for _, id := range in.Records {
				if in.LowCode != "" && agents[id] {
					out[id] = model.T(in.LowCode)
				}
			}
		}
	}
	return out
}

// cloudAgents names the cloud account of each agent read from one.
func cloudAgents(snapshots ...*census.Snapshot) map[model.ID]model.Text {
	out := map[model.ID]model.Text{}
	for _, s := range snapshots {
		agents := agentIDs(s)
		for _, in := range s.Inputs {
			for _, id := range in.Records {
				if in.Cloud != nil && agents[id] {
					out[id] = model.T(in.Cloud.Provider + ":" + in.Cloud.Account)
				}
			}
		}
	}
	return out
}

// reportRegistry names the registry entries the census found stale.
func reportRegistry(s *census.Snapshot) *report.Registry {
	if s.Registry == nil {
		return nil
	}
	flagged := map[model.ID]bool{}
	for _, f := range s.Findings {
		flagged[f.Subject] = true
	}
	r := &report.Registry{Tenant: s.Tenant, ComparedAt: s.TakenAt, SourceSHA256: s.Registry.Digest}
	for _, name := range slices.Sorted(maps.Keys(s.Registry.LastMatched)) {
		if flagged[model.NewID(s.Tenant, model.KindAgent, "registry", name)] {
			r.Stale = append(r.Stale, model.T(name))
		}
	}
	return r
}

// reportDiff fills the references of a diff with the records and findings.
func reportDiff(old, new *census.Snapshot, d census.Diff) report.Diff {
	out := report.Diff{Tenant: new.Tenant, From: old.TakenAt, To: new.TakenAt, OpenBefore: openBySeverity(old),
		CoverageFrom: reportCoverage(old.Coverage), CoverageTo: reportCoverage(new.Coverage),
		Repos: repoAgents(old, new), SaaS: saasAgents(old, new), LowCode: lowcodeAgents(old, new), Cloud: cloudAgents(old, new)}
	records := func(s *census.Snapshot, refs []census.Ref) []model.Record {
		byID := map[model.ID]model.Record{}
		for _, r := range s.Records {
			byID[r.RecordID()] = r
		}
		var list []model.Record
		for _, ref := range refs {
			list = append(list, byID[ref.ID])
		}
		return list
	}
	out.Added, out.Removed, out.Unread = records(new, d.Added), records(old, d.Removed), records(old, d.Unread)
	for _, c := range d.Changed {
		change := report.Change{Tenant: new.Tenant, ID: c.ID, Kind: c.Kind}
		for _, f := range c.Fields {
			change.Fields = append(change.Fields,
				report.FieldChange{Path: model.T(f.Path), Old: leaf(f.Old), New: leaf(f.New)})
		}
		out.Changed = append(out.Changed, change)
	}
	findings := func(s *census.Snapshot) map[model.ID]model.Finding {
		byID := map[model.ID]model.Finding{}
		for _, f := range s.Findings {
			byID[f.ID] = f
		}
		return byID
	}
	now, before := findings(new), findings(old)
	for _, ref := range d.FindingsNew {
		out.FindingsNew = append(out.FindingsNew, now[ref.ID])
	}
	for _, c := range d.FindingsClosed {
		out.FindingsClosed = append(out.FindingsClosed, report.Closed{Finding: before[c.ID], Reason: c.Reason})
	}
	for _, f := range d.FindingsUnread {
		out.FindingsUnread = append(out.FindingsUnread, before[f.ID])
	}
	return out
}

// openBySeverity counts a census's open findings, the way census.Compare
// reads open: a finding with no state is open.
func openBySeverity(s *census.Snapshot) map[model.Severity]int {
	out := map[model.Severity]int{}
	for _, f := range s.Findings {
		if f.State == model.StateOpen || f.State == "" {
			out[f.Severity]++
		}
	}
	return out
}

// leaf shows a JSON value as text: a string without its quotes.
func leaf(raw []byte) model.Text {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return model.T(s)
	}
	return model.T(string(raw))
}
