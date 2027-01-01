package msp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/safeout"
)

type wire struct {
	Schema      string    `json:"schema"`
	GeneratedAt time.Time `json:"generated_at"`
	Limits      RunLimits `json:"limits"`
	Totals      Totals    `json:"totals"`
	Tenants     []Tenant  `json:"tenants"`
	Unread      []Unread  `json:"unread"`
}

// JSON is the report as muster.msp/1.0.
func JSON(r Report) []byte {
	w := wire{Schema, r.Now.UTC(), r.Limits, r.Totals, r.Tenants, r.Unread}
	if w.Tenants == nil {
		w.Tenants = []Tenant{}
	}
	if w.Unread == nil {
		w.Unread = []Unread{}
	}
	data, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		panic("msp: " + err.Error()) // every field is a number, a string, a time or a model.Text
	}
	return safeout.JSON(append(data, '\n'))
}

var header = []string{"TENANT", "NAME", "AGENTS", "UNKNOWN", "CRIT", "HIGH", "NEW", "TOP", "HOSTS", "STALE", "AGE", "CHANGE"}

func cells(t Tenant, text func(model.Text) string) []string {
	hosts := strconv.Itoa(t.Coverage.HostsCollected) + "/-"
	if t.Coverage.HostsExpected != nil {
		hosts = strconv.Itoa(t.Coverage.HostsCollected) + "/" + strconv.Itoa(*t.Coverage.HostsExpected)
	}
	return []string{text(model.T(t.Slug)), text(t.Name), strconv.Itoa(t.Agents), strconv.Itoa(t.UnknownAgents),
		strconv.Itoa(t.Findings.Critical), strconv.Itoa(t.Findings.High), strconv.Itoa(t.NewThisWeek), strconv.Itoa(t.TopScore),
		hosts, strconv.Itoa(t.Coverage.StaleHosts + t.Coverage.StaleRepos + t.Coverage.StaleSaaS),
		strconv.Itoa(t.AgeDays) + "d", change(t)}
}

func change(t Tenant) string {
	if t.Trend == nil {
		return "-"
	}
	out := fmt.Sprintf("%+d/%+d/%+d", t.Trend.Agents, t.Trend.Critical, t.Trend.High)
	if n := t.Trend.NotChecked; n > 0 {
		out += " (" + strconv.Itoa(n) + " not checked)"
	}
	return out
}

func totalsRow(r Report) []string {
	n := r.Totals
	return []string{"total", "", strconv.Itoa(n.Agents), strconv.Itoa(n.UnknownAgents), strconv.Itoa(n.Critical), strconv.Itoa(n.High),
		strconv.Itoa(n.NewThisWeek), "", strconv.Itoa(n.HostsCollected) + "/" + strconv.Itoa(n.HostsExpected), strconv.Itoa(n.StaleInputs), "", ""}
}

func texts(l []model.Text, text func(model.Text) string) string {
	out := make([]string, len(l))
	for i, t := range l {
		out[i] = text(t)
	}
	return strings.Join(out, ", ")
}

// nameLines are the lines a tenant's allowed names make, one per list.
func nameLines(t Tenant, text func(model.Text) string) []string {
	n := t.Names
	if n == nil {
		return nil
	}
	var out []string
	if len(n.Agents) > 0 {
		parts := make([]string, len(n.Agents))
		for i, a := range n.Agents {
			parts[i] = text(a.Name) + " (" + strconv.Itoa(a.Score) + ")"
		}
		out = append(out, "top agents: "+strings.Join(parts, ", "))
	}
	for _, l := range []struct {
		label string
		list  []model.Text
	}{{"stale hosts", n.StaleHosts}, {"stale repositories", n.StaleRepos}, {"stale accounts", n.StaleSaaS}} {
		if len(l.list) > 0 {
			out = append(out, l.label+": "+texts(l.list, text))
		}
	}
	if n.Omitted > 0 {
		out = append(out, strconv.Itoa(n.Omitted)+" more not listed")
	}
	return out
}

func limitLine(r Report) string {
	l := r.Limits
	return fmt.Sprintf("%d of %d tenants summarised, %d unread, %d not opened (limit %d tenants, %d MiB per snapshot)",
		r.Totals.Tenants, l.TenantsFound, r.Totals.Unread, l.TenantsSkipped, l.MaxTenants, l.MaxSnapshotBytes>>20)
}

// Table is the report for a terminal.
func Table(r Report) []byte {
	var b bytes.Buffer
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, strings.Join(header, "\t"))
	for _, t := range r.Tenants {
		fmt.Fprintln(w, strings.Join(cells(t, safeout.Term), "\t"))
	}
	fmt.Fprintln(w, strings.Join(totalsRow(r), "\t"))
	w.Flush()
	rows := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
	for i, l := range rows {
		rows[i] = strings.TrimRight(l, " ")
	}
	b.Reset()
	b.WriteString(strings.Join(rows, "\n") + "\n")
	b.WriteString("\nCHANGE is agents/critical/high since the census before.\n")
	for _, t := range r.Tenants {
		if lines := nameLines(t, safeout.Term); len(lines) > 0 {
			b.WriteString("\nnames in " + safeout.Term(model.T(t.Slug)) + " (allowed by that tenant)\n")
			for _, l := range lines {
				b.WriteString("  " + l + "\n")
			}
		}
	}
	if len(r.Unread) > 0 {
		b.WriteString("\nnot read\n")
		for _, u := range r.Unread {
			b.WriteString("  " + safeout.Term(model.T(u.Slug)) + "  " + safeout.Term(model.T(u.Reason)) + "\n")
		}
	}
	b.WriteString("\n" + limitLine(r) + "\n")
	return b.Bytes()
}

// Markdown is the report as a Markdown document.
func Markdown(r Report) []byte {
	var b strings.Builder
	row := func(c []string) {
		b.WriteString("|")
		for _, x := range c {
			b.WriteString(" " + x + " |")
		}
		b.WriteString("\n")
	}
	b.WriteString("# MSP summary\n\n")
	row(header)
	b.WriteString("|" + strings.Repeat("---|", len(header)) + "\n")
	for _, t := range r.Tenants {
		row(cells(t, safeout.MD))
	}
	row(totalsRow(r))
	b.WriteString("\nCHANGE is agents/critical/high since the census before.\n")
	for _, t := range r.Tenants {
		if lines := nameLines(t, safeout.MD); len(lines) > 0 {
			b.WriteString("\n## Names in " + safeout.MD(model.T(t.Slug)) + "\n\n")
			for _, l := range lines {
				b.WriteString("- " + l + "\n")
			}
		}
	}
	if len(r.Unread) > 0 {
		b.WriteString("\n## Not read\n\n")
		for _, u := range r.Unread {
			b.WriteString("- " + safeout.MD(model.T(u.Slug)) + ": " + safeout.MD(model.T(u.Reason)) + "\n")
		}
	}
	b.WriteString("\n" + limitLine(r) + "\n")
	return []byte(b.String())
}
