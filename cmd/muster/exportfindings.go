package main

import (
	"flag"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/export"
	"github.com/Vasant18/muster/internal/report"
)

// findingsExports are the `export` kinds that list findings, and the file
// each writes into reports/<census time>/.
var findingsExports = map[string]struct {
	file  string
	write func(report.Snapshot, *report.Diff, *catalog.Catalog, export.Options) export.Result
}{
	"siem-jsonl":  {"siem-findings.jsonl", export.SIEMJSONL},
	"siem-cef":    {"siem-findings.cef", export.SIEMCEF},
	"tickets-csv": {"tickets.csv", export.TicketsCSV},
}

// exportFlags declares the flags of the findings exports.
func exportFlags() (fs *flag.FlagSet, slug, include *string, limit *int) {
	fs = flag.NewFlagSet("export", flag.ContinueOnError)
	return fs, fs.String("tenant", "", ""), fs.String("include", "", ""), fs.Int("limit", 0, "")
}

// exportKind is what the export command is asked for, or "" when the
// arguments do not parse as one kind.
func exportKind(args []string) string {
	fs, _, _, _ := exportFlags()
	rest, err := parseArgs(fs, args)
	if err != nil || len(rest) != 1 {
		return ""
	}
	return rest[0]
}

// exportOptions reads --include (a list of accepted and closed) and --limit.
func exportOptions(include string, limit int) (export.Options, bool) {
	opts := export.Options{Limit: limit}
	if include == "" {
		return opts, true
	}
	for part := range strings.SplitSeq(include, ",") {
		switch part {
		case "accepted":
			opts.Accepted = true
		case "closed":
			opts.Closed = true
		default:
			return opts, false
		}
	}
	return opts, true
}

// exportFindings writes the open findings of the latest census for a SIEM or
// a ticket system. With --include closed it reads the census before as well,
// so a finding fixed since then is written as closed.
func (a *app) exportFindings(args []string) int {
	flags, slug, include, limit := exportFlags()
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) != 1 || *limit < 0 || *limit > export.DefaultLimit {
		return a.usage("export")
	}
	spec := findingsExports[rest[0]]
	opts, ok := exportOptions(*include, *limit)
	if !ok {
		return a.usage("export")
	}
	return a.withSnapshots(*slug, func(s stored) int {
		latest, code := a.readCensus(s, s.names[len(s.names)-1])
		if code != exitOK {
			return code
		}
		var diff *report.Diff
		if opts.Closed && len(s.names) > 1 {
			previous, code := a.readCensus(s, s.names[len(s.names)-2])
			if code != exitOK {
				return code
			}
			d, err := census.Compare(previous, latest)
			if err != nil {
				return a.internal(err)
			}
			rd := reportDiff(previous, latest, d)
			diff = &rd
		} else if opts.Closed {
			a.say("there is one census only, so no finding is written as closed")
		}
		set, err := s.tenant.Settings(toml.Unmarshal)
		if err != nil {
			return a.unreadable("tenant.toml", err)
		}
		cat, err := catalog.Builtin()
		if err != nil {
			return a.internal(err)
		}
		res := spec.write(reportSnapshot(latest, set.Name), diff, cat, opts)
		for _, n := range res.Notes() {
			a.say("%s: %s", spec.file, n)
		}
		return a.writeReports(s.tenant, latest.TakenAt, map[string][]byte{spec.file: res.Data})
	})
}
