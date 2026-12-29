package network

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Proxy CSV fields, by the name --column uses.
const (
	fTime      = "time"
	fClientIP  = "client-address"
	fClient    = "client-name"
	fDest      = "destination"
	fURL       = "url"
	fBytesOut  = "bytes-out"
	fBytesIn   = "bytes-in"
	fUser      = "user"
	fUserAgent = "user-agent"
	fAction    = "action"
)

var proxyFieldOrder = []string{fTime, fClientIP, fClient, fDest, fURL, fBytesOut, fBytesIn, fUser, fUserAgent, fAction}

// Headers are compared without case, spaces, "_", "-", "." and "/". A header that is
// not here is not read: "hostname", "identity", "src", "dst" and "bytes" mean
// different things in different products and are used only with --column.
var proxyAliases = map[string][]string{
	fTime:      {"time", "datetime", "receivetime", "timestamp", "generatedtime"},
	fClientIP:  {"cip", "sourceaddress", "sourceip", "srcip", "clientip", "internalip"},
	fClient:    {"devicehostname", "devicename"},
	fDest:      {"host", "queryname", "domain", "destinationhost"},
	fURL:       {"url", "requesturl", "urlfilename"},
	fBytesOut:  {"reqsize", "bytessent", "sentbyte"},
	fBytesIn:   {"respsize", "bytesreceived", "rcvdbyte"},
	fUser:      {"login", "sourceuser", "email", "user", "username"},
	fUserAgent: {"ua", "useragent"},
	fAction:    {"action"},
}

func normHeader(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch r {
		case ' ', '_', '-', '.', '/', '\t':
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ColumnFields lists the field names --column accepts.
func ColumnFields() []string { return slices.Clone(proxyFieldOrder) }

type csvBinding struct {
	idx   map[string]int // field -> column
	n     int
	read  []string // cleaned headers read
	unrd  []string // cleaned headers not read
	extra int
}

// splitCSV splits one line into n cells. It reads quoted cells with "" for a
// quote, within one line; a quote left open at the end of the line, or text
// after a closing quote, makes the row unreadable.
func splitCSV(line string) ([]string, bool) {
	var cells []string
	i := 0
	for {
		if i < len(line) && line[i] == '"' {
			var b strings.Builder
			i++
			closed := false
			for i < len(line) {
				if line[i] == '"' {
					if i+1 < len(line) && line[i+1] == '"' {
						b.WriteByte('"')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				b.WriteByte(line[i])
				i++
			}
			if !closed || i < len(line) && line[i] != ',' {
				return nil, false
			}
			cells = append(cells, b.String())
		} else {
			j := strings.IndexByte(line[i:], ',')
			if j < 0 {
				cells = append(cells, line[i:])
				return cells, true
			}
			cells = append(cells, line[i:i+j])
			i += j
		}
		if i >= len(line) {
			return cells, true
		}
		i++ // the comma
		if i == len(line) {
			return append(cells, ""), true
		}
	}
}

// bindHeader maps the header's columns to fields.
func (r *run) bindHeader(f *fileRun, header []string, used map[string]bool) (*csvBinding, error) {
	b := &csvBinding{idx: map[string]int{}, n: len(header)}
	norms := make([]string, len(header))
	for i, h := range header {
		norms[i] = normHeader(h)
	}
	owner := map[int]string{}
	for _, field := range proxyFieldOrder {
		var want []string
		if h, ok := r.opt.Columns[field]; ok {
			want = []string{normHeader(h)}
		} else {
			want = proxyAliases[field]
		}
		var found []int
		for i, n := range norms {
			if n != "" && slices.Contains(want, n) {
				found = append(found, i)
			}
		}
		if len(found) > 1 {
			return nil, refuse(CodeAmbiguousHeader, f.name, "two columns fit the %s field; pick one with --column %s=HEADER", field, field)
		}
		if _, mapped := r.opt.Columns[field]; mapped && len(found) == 0 {
			return nil, refuse(CodeUsage, f.name, "--column %s names a header that this file does not have", field)
		}
		if len(found) == 1 {
			if _, mapped := r.opt.Columns[field]; mapped {
				used[field] = true
			}
			if other, taken := owner[found[0]]; taken {
				return nil, refuse(CodeAmbiguousHeader, f.name, "one column fits both the %s and the %s field", other, field)
			}
			owner[found[0]] = field
			b.idx[field] = found[0]
		}
	}
	switch {
	case !has(b.idx, fTime):
		return nil, refuse(CodeMissingField, f.name, "no column holds the time (headers read: time, datetime, receivetime, timestamp, generatedtime)")
	case !has(b.idx, fClientIP) && !has(b.idx, fClient):
		return nil, refuse(CodeMissingField, f.name, "no column holds the client address or the client name")
	case !has(b.idx, fDest) && !has(b.idx, fURL):
		return nil, refuse(CodeMissingField, f.name, "no column holds the destination name or the URL")
	}
	for i, h := range header {
		clean := plainText(h, MaxUnreadLen)
		if r.opt.IsSecretLike != nil && r.opt.IsSecretLike(h) {
			clean = "_"
		}
		if _, ok := owner[i]; ok {
			b.read = append(b.read, clean)
		} else if len(b.unrd) < MaxUnread {
			b.unrd = append(b.unrd, clean)
		} else {
			b.extra++
		}
	}
	return b, nil
}

func has(m map[string]int, k string) bool { _, ok := m[k]; return ok }

// readProxy reads one proxy CSV file.
func (r *run) readProxy(f *fileRun, s *stream, used map[string]bool) error {
	var bind *csvBinding
	var header []string
	for {
		line, tooLong, ok, err := s.next()
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		n := int(s.lines)
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		if bind == nil {
			if tooLong || !validUTF8(line) {
				return refuse(CodeMissingField, f.name, "the header row cannot be read")
			}
			cells, ok := splitCSV(string(line))
			if !ok || len(cells) < 2 {
				return refuse(CodeNotAnExport, f.name, "the file is not CSV with a header row")
			}
			header = cells
			if bind, err = r.bindHeader(f, header, used); err != nil {
				return err
			}
			f.columns, f.unread = bind.read, bind.unrd
			continue
		}
		f.rows++
		if tooLong {
			r.drop(f, DropLineTooLong, n)
			continue
		}
		if !validUTF8(line) {
			r.drop(f, DropBadEncoding, n)
			continue
		}
		cells, ok := splitCSV(string(line))
		if !ok || len(cells) != bind.n {
			r.drop(f, DropBadFieldCount, n)
			continue
		}
		if err := r.proxyRow(f, n, bind, cells); err != nil {
			return err
		}
	}
	if bind == nil {
		return refuse(CodeMissingField, f.name, "the file has no header row")
	}
	if s.partial != "" {
		f.partial = true
		r.partials[s.partial] = true
	}
	if !s.endsNL && lastLineBad(f, s) {
		f.partial = true
		r.partials[PartialIncompleteLine] = true
	}
	return nil
}

func (r *run) proxyRow(f *fileRun, line int, b *csvBinding, cells []string) error {
	r.counts.RowsRead++
	cell := func(field string) string {
		i, ok := b.idx[field]
		if !ok {
			return ""
		}
		c := strings.TrimSpace(cells[i])
		if c == "-" {
			return ""
		}
		if c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
			r.formulas++
		}
		return c
	}
	t, odd, ok, err := r.csvTime(f, cell(fTime))
	if err != nil {
		return err
	}
	if odd {
		r.counts.AmbiguousLocalTime++
	}
	if !r.seeTime(f, line, t, ok) {
		return nil
	}
	var c *clientAgg
	switch name, addr := cell(fClient), cell(fClientIP); {
	case name != "":
		label, valid := ValidIdent(name)
		kind := ClientName
		if !valid {
			kind = ClientInvalid
		}
		r.rowsWithClient++
		if valid {
			switch r.opt.Scope.checkName(label) {
			case nameOutOfScope:
				r.outScope++
				if len(r.firstOut) < 5 {
					r.firstOut = append(r.firstOut, label)
				}
				r.drop(f, DropOutOfScope, line)
				return nil
			case nameUnscoped:
				r.counts.UnscopedNames++
			}
		} else {
			r.counts.UnscopedNames++
		}
		r.inScope++
		if c, err = r.client(kind, label, name); err != nil {
			return err
		}
	case addr != "":
		a, valid := ParseAddr(SplitHostPort(addr))
		if !valid {
			r.drop(f, DropBadAddress, line)
			return nil
		}
		if !r.scopeAddr(f, line, a) {
			return nil
		}
		if c, err = r.client(ClientAddress, a.String(), ""); err != nil {
			return err
		}
	default:
		r.drop(f, DropNoClient, line)
		return nil
	}

	var names []string
	bad := 0
	seen := 0
	for _, raw := range []string{cell(fDest), cell(fURL)} {
		if raw == "" {
			continue
		}
		seen++
		host, ip := urlHost(raw)
		n, valid := ValidName(host)
		switch {
		case ip:
			r.counts.NamesNotInList++
		case !valid || strings.Contains(host, "*"):
			bad++
		case !slices.Contains(names, n):
			names = append(names, n)
		}
	}
	if seen == 0 {
		r.drop(f, DropNoName, line)
		return nil
	}
	if len(names) == 0 && bad > 0 {
		r.drop(f, DropBadName, line)
		r.counts.NamesNotInList++
		return nil
	}
	blocked := int64(0)
	if isBlocked(cell(fAction)) {
		blocked = 1
	}
	out, outOK := byteCount(cell(fBytesOut))
	in, inOK := byteCount(cell(fBytesIn))
	if (has(b.idx, fBytesOut) && !outOK) || (has(b.idx, fBytesIn) && !inOK) {
		r.counts.BytesUnknown++
	}
	matched := false
	for _, n := range names {
		entry, hit := r.opt.List.Match(n)
		if !hit {
			r.counts.NamesNotInList++
			continue
		}
		matched = true
		if err := r.addUsage(c, entry, ViaProxy, t, usageDelta{events: 1, blocked: blocked, out: out, in: in}); err != nil {
			return err
		}
	}
	if !matched {
		return nil
	}
	r.counts.RowsAI++
	if u := cell(fUser); u != "" {
		if label, valid := ValidIdent(u); valid && (r.opt.IsSecretLike == nil || !r.opt.IsSecretLike(label)) {
			c.addUser(label)
		} else {
			c.addUser("invalid:" + sum12(u))
		}
	}
	if tok := uaProduct(cell(fUserAgent)); tok != "" && (r.opt.IsSecretLike == nil || !r.opt.IsSecretLike(tok)) {
		c.addUA(tok)
	}
	return nil
}

func isBlocked(action string) bool {
	a := strings.ToLower(action)
	for _, w := range []string{"block", "deny", "denied", "drop", "reject"} {
		if strings.Contains(a, w) {
			return true
		}
	}
	return false
}

// urlHost reduces a URL, or a host written alone, to its host: the scheme,
// userinfo, port, path, query and fragment are dropped and never read. ip is
// true when the host is an address, which is not a name.
func urlHost(u string) (host string, ip bool) {
	u = strings.TrimSpace(u)
	if i := strings.Index(u, "://"); i > 0 && i <= 16 {
		u = u[i+3:]
	} else if strings.HasPrefix(u, "//") {
		u = u[2:]
	}
	if i := strings.IndexAny(u, "/?#\\"); i >= 0 {
		u = u[:i]
	}
	if i := strings.LastIndexByte(u, '@'); i >= 0 {
		u = u[i+1:]
	}
	host = SplitHostPort(u)
	if strings.HasPrefix(u, "[") {
		host = strings.Trim(SplitHostPort(u), "[]")
	} else if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.Contains(host[:i], ":") && isPort(host[i+1:]) {
		host = host[:i]
	}
	if _, err := netip.ParseAddr(strings.TrimSuffix(host, ".")); err == nil {
		return host, true
	}
	return host, false
}

var csvTimeLayouts = []string{"2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006/01/02 15:04:05", "Mon Jan _2 15:04:05 2006", "Mon Jan 2 15:04:05 2006"}

// csvTime reads a proxy time. A time with no zone is read in --tz; without
// --tz the set is refused. A local time that does not exist, or occurs twice at
// a clock change, is read as its first instant and reported through odd.
func (r *run) csvTime(f *fileRun, s string) (t time.Time, odd, ok bool, err error) {
	if s == "" {
		return time.Time{}, false, false, nil
	}
	if t, ok := epochTime(s); ok && !strings.ContainsAny(s, "eE") && isDigits(strings.ReplaceAll(s, ".", "")) && len(strings.ReplaceAll(s, ".", "")) >= 9 {
		return t, false, true, nil
	}
	if t, ok := isoTime(s); ok {
		return t, false, true, nil
	}
	for _, layout := range csvTimeLayouts {
		w, perr := time.Parse(layout, s)
		if perr != nil {
			continue
		}
		if r.opt.TZ == nil {
			return time.Time{}, false, false, refuse(CodeTimeZoneUnknown, f.name, "a time has no zone; give the zone of the export with --tz (UTC or an IANA name)")
		}
		t, odd := localInstant(r.opt.TZ, w)
		return t, odd, true, nil
	}
	return time.Time{}, false, false, nil
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// localInstant reads wall-clock fields in a zone. When the wall time occurs
// twice the first instant is used; when it does not exist the zone's own
// reading is used. odd reports either case.
func localInstant(loc *time.Location, w time.Time) (time.Time, bool) {
	y, mo, d := w.Date()
	h, mi, sec := w.Clock()
	base := time.Date(y, mo, d, h, mi, sec, 0, loc)
	wall := time.Date(y, mo, d, h, mi, sec, 0, time.UTC)
	var cands []time.Time
	for _, ref := range []time.Time{base, base.Add(-24 * time.Hour), base.Add(24 * time.Hour)} {
		_, off := ref.Zone()
		c := wall.Add(-time.Duration(off) * time.Second)
		cy, cmo, cd := c.In(loc).Date()
		ch, cmi, cs := c.In(loc).Clock()
		if cy == y && cmo == mo && cd == d && ch == h && cmi == mi && cs == sec && !slices.ContainsFunc(cands, c.Equal) {
			cands = append(cands, c)
		}
	}
	switch len(cands) {
	case 0:
		return base.UTC(), true
	case 1:
		return cands[0].UTC(), false
	}
	slices.SortFunc(cands, func(a, b time.Time) int { return a.Compare(b) })
	return cands[0].UTC(), true
}
