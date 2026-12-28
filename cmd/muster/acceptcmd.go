package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/safeout"
	"github.com/Vasant18/muster/internal/tenant"
)

const acceptedFile = "accepted.toml"

func (a *app) acceptCmd(args []string) int {
	flags := flag.NewFlagSet("accept", flag.ContinueOnError)
	slug := flags.String("tenant", "", "")
	reason := flags.String("reason", "", "")
	by := flags.String("by", "", "")
	days := flags.Int("days", 0, "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) != 2 || *days < 1 {
		return a.usage("accept")
	}
	if name, domain, ok := strings.Cut(*by, "@"); !ok || name == "" || domain == "" || strings.ContainsAny(*by, " \t\n") {
		a.say("--by is the e-mail address of who accepts the risk")
		return exitUsage
	}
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
	set, err := t.Settings(toml.Unmarshal)
	if err != nil {
		return a.unreadable("tenant.toml", err)
	}

	data, err := t.ReadFile(acceptedFile, acceptedMax)
	var entries []census.Acceptance
	switch {
	case errors.Is(err, os.ErrNotExist):
		data = []byte("schema = \"muster.accepted/1.0\"\n")
	case err != nil:
		return a.unreadable(acceptedFile, err)
	default:
		if entries, err = census.ParseAccepted(data); err != nil {
			return a.unreadable(acceptedFile, err)
		}
	}

	today := a.clock.Now().UTC()
	severity, findings := latestReported(t, rest[0], model.ID(rest[1]))
	entry := census.Acceptance{Rule: rest[0], Subject: model.ID(rest[1]), Reason: model.T(*reason), By: model.T(*by),
		Severity: severity, Findings: findings, Created: today.Format(time.DateOnly), Expires: today.AddDate(0, 0, min(*days, 100000)).Format(time.DateOnly)}
	if why := entry.Check(today, set.AcceptMaxDays); why != "" {
		a.say("not accepted: %s", term(why))
		return exitUsage
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	data = fmt.Appendf(data, "\n[[accept]]\nrule = %s\nsubject = %s\nreason = %s\nby = %s\ncreated = %s\nexpires = %s\n",
		safeout.TOMLString(model.T(entry.Rule)), safeout.TOMLString(model.T(string(entry.Subject))),
		safeout.TOMLString(entry.Reason), safeout.TOMLString(entry.By), entry.Created, entry.Expires)

	if entry.Severity != "" {
		data = fmt.Appendf(data, "severity = %s\n", safeout.TOMLString(model.T(entry.Severity)))
	}

	if len(entry.Findings) > 0 {
		ids := make([]string, len(entry.Findings))
		for i, id := range entry.Findings {
			ids[i] = safeout.TOMLString(model.T(string(id)))
		}
		data = fmt.Appendf(data, "findings = [%s]\n", strings.Join(ids, ", "))
	}

	// A file that lists accept in another form cannot take one more table.
	after, err := census.ParseAccepted(data)
	if err != nil || len(after) != len(entries)+1 || len(data) > acceptedMax {
		a.say("%s: refused: the entry cannot be added to this file; add it by hand", acceptedFile)
		return exitRefused
	}
	if err := t.WriteFile(acceptedFile, data); err != nil {
		return a.fail(acceptedFile, err)
	}
	fmt.Fprintf(a.stdout, "accepted %s on %s until %s; the next census applies it\n",
		term(entry.Rule), term(string(entry.Subject)), entry.Expires)
	return exitOK
}

// latestReported is what the latest census holds for a rule and subject: the
// findings an acceptance made now accepts, and the highest of their severities.
// Both are empty when no census holds one.
func latestReported(t *tenant.Tenant, rule string, subject model.ID) (string, []model.ID) {
	st, done, err := snapshots(t)
	if err != nil {
		return "", nil
	}
	defer done()
	snap, err := latestCensus(st)
	if err != nil || snap == nil {
		return "", nil
	}
	var ids []model.ID
	worst, high := "", model.Info
	for _, f := range snap.Findings {
		if f.Rule != rule || f.Subject != subject {
			continue
		}
		ids = append(ids, f.ID)
		if f.Severity >= high {
			worst, high = f.Severity.Name(), f.Severity
		}
	}
	slices.Sort(ids)
	return worst, ids
}
