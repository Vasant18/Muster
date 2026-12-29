package network

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Read turns the files of one import set into the stored form. It refuses the
// whole set at the first file it cannot trust. The notices are plain
// statements for the operator; none holds log content, but file names are the
// operator's and the caller escapes them.
func Read(files []File, opt Options) (*Import, []string, error) {
	if err := checkSet(files, opt); err != nil {
		return nil, nil, err
	}
	r := newRun(opt)
	order := slices.Clone(files)
	slices.SortStableFunc(order, func(a, b File) int { return cmp.Compare(kindRank(a.Kind), kindRank(b.Kind)) })
	for _, f := range order {
		r.kinds[f.Kind] = true
	}
	var setBytes int64
	var inputs []InputFile
	var notices []string
	seen := map[string]bool{}
	used := map[string]bool{}
	for _, f := range order {
		fr := &fileRun{kind: f.Kind, name: f.Name, dropped: map[string]int{}, first: map[string][]int{}}
		s, err := openStream(f, &setBytes)
		if err != nil {
			return nil, nil, err
		}
		switch f.Kind {
		case ZeekDNS, ZeekConn:
			err = r.readZeek(fr, s, f.Kind)
		case ProxyCSV:
			err = r.readProxy(fr, s, used)
		case VeilAudit:
			err = r.readVeil(fr, s)
		}
		s.close()
		if err != nil {
			return nil, nil, err
		}
		sum := s.sum()
		if seen[string(f.Kind)+sum] {
			return nil, nil, refuse(CodeUsage, f.Name, "the same file was given twice")
		}
		seen[string(f.Kind)+sum] = true
		if bad := fr.dropped[DropBadJSON] + fr.dropped[DropBadFieldCount] + fr.dropped[DropBadEncoding] + fr.dropped[DropLineTooLong]; fr.rows > 0 && int64(bad)*2 > fr.rows {
			return nil, nil, refuse(CodeMostlyUnread, f.Name, "%d of %d rows cannot be read", bad, fr.rows)
		}
		in := InputFile{Kind: f.Kind, SHA256: sum, Size: s.raw.n, ExpandedSize: s.expanded, Lines: s.lines, Rows: fr.rows,
			Dropped: fr.dropped, UnreadFields: fr.unread, ColumnsUsed: fr.columns, Partial: fr.partial}
		if s.gz == nil {
			in.ExpandedSize = s.raw.n
		}
		inputs = append(inputs, in)
		notices = append(notices, droppedNotices(f.Name, fr)...)
	}
	for field := range opt.Columns {
		if !used[field] {
			return nil, nil, refuse(CodeUsage, "", "--column %s names a header that no file has", plainText(field, 40))
		}
	}
	if err := r.verdicts(); err != nil {
		return nil, nil, err
	}
	slices.SortFunc(inputs, func(a, b InputFile) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.SHA256, b.SHA256)) })
	imp := r.result(inputs)
	if err := r.partialCheck(imp); err != nil {
		return nil, nil, err
	}
	imp.RulesNotEvaluated = notEvaluated(imp.Kinds)
	notices = append(notices, r.notices(imp)...)
	return imp, notices, nil
}

func kindRank(k Kind) int {
	for i, x := range Kinds {
		if x == k {
			return i
		}
	}
	return len(Kinds)
}

// checkSet checks what the command itself got wrong, before any file is read.
func checkSet(files []File, opt Options) error {
	has := map[Kind]bool{}
	for _, f := range files {
		if !f.Kind.valid() {
			return refuse(CodeUsage, f.Name, "unknown kind %s", plainText(string(f.Kind), 40))
		}
		has[f.Kind] = true
		if !ValidSource(opt.Source) || f.Kind.SourcePrefix() != strings.SplitN(opt.Source, ":", 2)[0] {
			return refuse(CodeUsage, "", "the source must be %s:NAME for %s", f.Kind.SourcePrefix(), f.Kind)
		}
	}
	switch {
	case len(files) == 0:
		return refuse(CodeUsage, "", "no files")
	case len(files) > lim.files:
		return refuse(CodeTooLarge, "", "%d files; the limit is %d", len(files), lim.files)
	case has[ZeekConn] && !has[ZeekDNS]:
		return refuse(CodeUsage, "", "zeek-conn needs zeek-dns in the same command: a connection log names no domain")
	case (has[ProxyCSV] || has[VeilAudit]) && (has[ZeekDNS] || has[ZeekConn] || has[ProxyCSV] && has[VeilAudit]):
		return refuse(CodeUsage, "", "give one source per command: zeek-dns with zeek-conn, or proxy-csv, or veil-audit")
	case opt.Scope.Empty():
		return refuse(CodeNoScope, "", "the tenant has no network_scope: say which addresses and names are yours")
	case opt.Now.IsZero():
		return refuse(CodeUsage, "", "no clock")
	case opt.List == nil && !has[VeilAudit]:
		return refuse(CodeUsage, "", "no AI domain list")
	}
	for field := range opt.Columns {
		if !slices.Contains(proxyFieldOrder, field) {
			return refuse(CodeUsage, "", "--column %s: not a field (the fields are %s)", plainText(field, 40), strings.Join(proxyFieldOrder, ", "))
		}
	}
	if c := opt.Covers; c != nil && (c.Start.After(c.End) || c.End.After(opt.Now)) {
		return refuse(CodeBadWindow, "", "the stated window must end before now and not start after it ends")
	}
	return nil
}

// verdicts applies the checks that need every row: the clock and the tenant.
func (r *run) verdicts() error {
	if r.counts.RowsRead > 0 && r.future*100 > r.counts.RowsRead {
		return refuse(CodeClockFault, "", "%d of %d rows are dated in the future: the sensor's clock is wrong", r.future, r.counts.RowsRead)
	}
	if r.rowsWithClient == 0 {
		return nil
	}
	switch {
	case r.inScope == 0:
		return refuse(CodeWrongTenant, "", "no row is from this tenant's scope; %d rows came from outside it (first: %s)", r.outScope, quoteList(r.firstOut))
	case !r.opt.FilterScope && r.outScope*10 > r.rowsWithClient:
		return refuse(CodeWrongTenant, "", "%d of %d rows are from outside this tenant's scope (first: %s); if the sensor is shared use --filter-scope",
			r.outScope, r.rowsWithClient, quoteList(r.firstOut))
	}
	return nil
}

func quoteList(l []string) string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = strconv.QuoteToASCII(s)
	}
	return strings.Join(out, ", ")
}

// partialCheck works out whether the set may be cut short and refuses it
// unless the operator accepted that.
func (r *run) partialCheck(imp *Import) error {
	if c := r.opt.Covers; c != nil {
		switch {
		case imp.Window == nil || imp.Window.End.Before(c.End.Add(-partialEdgeMargin)):
			r.partials[PartialEndsBefore] = true
		}
		if imp.Window != nil && imp.Window.Start.After(c.Start.Add(partialEdgeMargin)) {
			r.partials[PartialStartsAfter] = true
		}
	}
	for k := range r.partials {
		imp.PartialReasons = append(imp.PartialReasons, k)
	}
	slices.Sort(imp.PartialReasons)
	imp.Partial = len(imp.PartialReasons) > 0
	if imp.Partial && !r.opt.Partial {
		return refuse(CodePartial, "", "the set may be cut short (%s); give the whole export, or --partial to import it as partial", strings.Join(imp.PartialReasons, ", "))
	}
	return nil
}

func notEvaluated(kinds []Kind) []NotEvaluated {
	out := []NotEvaluated{}
	has := map[Kind]bool{}
	for _, k := range kinds {
		has[k] = true
	}
	switch {
	case has[VeilAudit]:
		out = append(out, NotEvaluated{Rule: "MS-040", Reason: "a VEIL audit names no domain, so it cannot raise MS-040; it only explains traffic"})
	case has[ZeekDNS] && !has[ZeekConn]:
		out = append(out, NotEvaluated{Rule: "MS-040", Reason: "only lookups are read: a connection log was not given, so no traffic volume is known"})
	}
	return out
}

func droppedNotices(name string, f *fileRun) []string {
	var out []string
	for _, reason := range dropReasons {
		n := f.dropped[reason]
		if n == 0 {
			continue
		}
		lines := make([]string, len(f.first[reason]))
		for i, l := range f.first[reason] {
			lines[i] = strconv.Itoa(l)
		}
		out = append(out, fmt.Sprintf("%s: %d row(s) dropped as %s (first lines: %s)", name, n, reason, strings.Join(lines, ", ")))
	}
	return out
}

// notices are the statements every import prints: what the logs can and cannot
// show, and the counts that say how much was read.
func (r *run) notices(imp *Import) []string {
	var out []string
	c := imp.Counts
	out = append(out, fmt.Sprintf("read %d row(s); %d matched an AI service; %d name(s) not on the AI list were counted and dropped",
		c.RowsRead, c.RowsAI, c.NamesNotInList))
	if imp.Window != nil {
		out = append(out, "the rows cover "+imp.Window.Start.Format(time.RFC3339)+" to "+imp.Window.End.Format(time.RFC3339)+"; the import says nothing outside it")
	} else {
		out = append(out, "no row had a usable time: the import is empty and says nothing")
	}
	if r.formulas > 0 {
		out = append(out, fmt.Sprintf("%d cell(s) start like a formula; they are read as text and neutralised in every output", r.formulas))
	}
	if c.SharedRows > 0 {
		out = append(out, fmt.Sprintf("%d row(s) are from addresses in network_shared; that traffic is reported as shared and never joined to a machine", c.SharedRows))
	}
	if c.UnscopedNames > 0 {
		out = append(out, fmt.Sprintf("%d row(s) name a client with no dot in its name; the scope cannot be checked for it", c.UnscopedNames))
	}
	if c.BytesUnattributed > 0 {
		out = append(out, fmt.Sprintf("%d byte(s) went to an address that also served a name not on the list, or two services; they are not attributed", c.BytesUnattributed))
	}
	if c.BytesUnknown > 0 {
		out = append(out, fmt.Sprintf("%d row(s) carry no byte count", c.BytesUnknown))
	}
	if c.AmbiguousLocalTime > 0 {
		out = append(out, fmt.Sprintf("%d local time(s) fall in a clock change and were read as their first instant", c.AmbiguousLocalTime))
	}
	if r.kinds[ProxyCSV] {
		out = append(out, "a CSV export carries no sign of being cut short: without --covers the import can only report the window it saw")
	}
	if r.kinds[VeilAudit] {
		out = append(out, "a VEIL audit line names no host and no plane: the plane in --source is your claim, and the export must be limited to it")
	} else {
		out = append(out, "private address plans overlap between customers, so a log from another customer may look in scope by address; your choice of --tenant and --source is the control",
			"a log shows only what its sensor saw: encrypted DNS and traffic that bypasses the sensor are not visible, and traffic is not proof of an agent")
	}
	return out
}
