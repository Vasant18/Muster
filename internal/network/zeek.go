package network

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
)

// zrow is one Zeek log row, from TSV or JSON. An empty string is absent.
type zrow struct {
	ts, orig, resp, query, rcode, rejected string
	origBytes, respBytes                   string
	answers, ttls                          []string
}

var zeekFields = map[string]bool{"ts": true, "id.orig_h": true, "id.resp_h": true, "query": true, "rcode_name": true,
	"rejected": true, "answers": true, "TTLs": true, "orig_bytes": true, "resp_bytes": true, "proto": true}

var errBadJSON = errors.New("bad json")

// readZeek reads one Zeek file of the given kind, TSV or JSON.
func (r *run) readZeek(f *fileRun, s *stream, kind Kind) error {
	var (
		json      *bool
		tsv       tsvState
		seenField bool
		parsed    int
		lastClose bool
		noFields  = true
	)
	tsv.reset()
	for {
		line, tooLong, ok, err := s.next()
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		n := int(s.lines)
		if len(line) == 0 {
			continue
		}
		if json == nil {
			isJSON := line[0] == '{'
			if !isJSON && line[0] != '#' {
				return refuse(CodeWrongKind, f.name, "the file is neither Zeek TSV nor Zeek JSON for %s", kind)
			}
			json = &isJSON
		}
		lastClose = bytes.HasPrefix(line, []byte("#close"))
		if tooLong {
			r.drop(f, DropLineTooLong, n)
			f.rows++
			continue
		}
		if !validUTF8(line) {
			r.drop(f, DropBadEncoding, n)
			f.rows++
			continue
		}
		if line[0] == '#' && !*json {
			if err := tsv.header(f, kind, line); err != nil {
				return err
			}
			if tsv.fieldsRead {
				for _, u := range tsv.unknown {
					r.unreadField(f, u)
				}
				noFields = false
				if err := tsv.require(f, kind); err != nil {
					return err
				}
			}
			continue
		}
		f.rows++
		var row zrow
		if *json {
			row, err = parseZeekJSON(line, func(n string) { r.unreadField(f, n) })
			if err != nil {
				r.drop(f, DropBadJSON, n)
				continue
			}
		} else {
			if tsv.cols == nil {
				return refuse(CodeMissingField, f.name, "a data line comes before any #fields line")
			}
			var good bool
			if row, good = tsv.row(line); !good {
				r.drop(f, DropBadFieldCount, n)
				continue
			}
		}
		parsed++
		if row.ts != "" && row.orig != "" && (kind == ZeekDNS && row.query != "" || kind == ZeekConn && row.resp != "") {
			seenField = true
		}
		if err := r.zeekRow(f, n, kind, row); err != nil {
			return err
		}
	}
	if json != nil && !*json && !lastClose {
		f.partial = true
		r.partials[PartialUnterminatedTSV] = true
	}
	if json != nil && *json && !s.endsNL && lastLineBad(f, s) {
		f.partial = true
		r.partials[PartialIncompleteLine] = true
	}
	if s.partial != "" {
		f.partial = true
		r.partials[s.partial] = true
	}
	if json != nil && !*json && noFields && f.rows > 0 {
		return refuse(CodeMissingField, f.name, "the TSV file has no #fields line")
	}
	if parsed > 0 && !seenField {
		return refuse(CodeWrongKind, f.name, "no row has the fields of a %s log", kind)
	}
	return nil
}

// lastLineBad reports whether the file's last line was dropped as unreadable,
// which, with no line end after it, says the file was cut.
func lastLineBad(f *fileRun, s *stream) bool {
	for _, reason := range []string{DropBadJSON, DropBadFieldCount} {
		for _, l := range f.first[reason] {
			if int64(l) == s.lines {
				return true
			}
		}
	}
	return false
}

type tsvState struct {
	sep, setSep, empty, unset string
	path                      string
	cols                      map[string]int
	n                         int
	fieldsRead                bool
	unknown                   []string
}

func (t *tsvState) reset() {
	t.sep, t.setSep, t.empty, t.unset = "\t", ",", "(empty)", "-"
	t.cols, t.n = nil, 0
}

// unescapeSep reads the #separator value: written as \x09, read as written.
func unescapeSep(v string) string {
	if strings.HasPrefix(v, `\x`) && len(v) == 4 {
		if n, err := strconv.ParseUint(v[2:], 16, 8); err == nil && n != 0 && n != '\n' && n != '\r' {
			return string([]byte{byte(n)})
		}
	}
	return "\t"
}

// header reads one # line. A #separator line starts a new block.
func (t *tsvState) header(f *fileRun, kind Kind, line []byte) error {
	t.fieldsRead = false
	text := string(line)
	if v, ok := strings.CutPrefix(text, "#separator "); ok {
		t.reset()
		t.sep = unescapeSep(strings.TrimSpace(v))
		return nil
	}
	name, rest, _ := strings.Cut(text[1:], t.sep)
	switch name {
	case "set_separator":
		if rest != "" {
			t.setSep = rest
		}
	case "empty_field":
		t.empty = rest
	case "unset_field":
		t.unset = rest
	case "path":
		want := "dns"
		if kind == ZeekConn {
			want = "conn"
		}
		if rest != want {
			return refuse(CodeWrongKind, f.name, "the file is a Zeek log of another kind; %s wants #path %s", kind, want)
		}
		t.path = rest
	case "fields":
		cols := strings.Split(rest, t.sep)
		t.cols = map[string]int{}
		t.unknown = t.unknown[:0]
		for i, c := range cols {
			if !zeekFields[c] {
				t.unknown = append(t.unknown, c)
			}
			if zeekFields[c] {
				if _, dup := t.cols[c]; !dup {
					t.cols[c] = i
				}
			}
		}
		t.n = len(cols)
		t.fieldsRead = true
	}
	return nil
}

// require refuses a #fields line that lacks a field the kind needs.
func (t *tsvState) require(f *fileRun, kind Kind) error {
	need := []string{"ts", "id.orig_h", "query"}
	if kind == ZeekConn {
		need = []string{"ts", "id.orig_h", "id.resp_h"}
	}
	for _, n := range need {
		if _, ok := t.cols[n]; !ok {
			return refuse(CodeMissingField, f.name, "the #fields line has no %s column, which a %s log needs", n, kind)
		}
	}
	return nil
}

func (t *tsvState) row(line []byte) (zrow, bool) {
	cells := strings.Split(string(line), t.sep)
	if len(cells) != t.n {
		return zrow{}, false
	}
	get := func(name string) string {
		i, ok := t.cols[name]
		if !ok || cells[i] == t.unset || cells[i] == t.empty {
			return ""
		}
		return cells[i]
	}
	row := zrow{ts: get("ts"), orig: get("id.orig_h"), resp: get("id.resp_h"), query: get("query"), rcode: get("rcode_name"),
		rejected: get("rejected"), origBytes: get("orig_bytes"), respBytes: get("resp_bytes")}
	if v := get("answers"); v != "" {
		row.answers = splitLimit(v, t.setSep, MaxAnswers)
	}
	if v := get("TTLs"); v != "" {
		row.ttls = splitLimit(v, t.setSep, MaxAnswers)
	}
	return row, true
}

func splitLimit(s, sep string, n int) []string {
	return strings.SplitN(s, sep, n+1)[:min(n, strings.Count(s, sep)+1)]
}

// parseZeekJSON reads the members a Zeek log row needs. The connection ID is
// read flat ("id.orig_h") or nested ("id": {"orig_h": ...}). A member that
// appears twice makes the line unreadable.
func parseZeekJSON(line []byte, unread func(string)) (zrow, error) {
	vals := map[string]string{}
	lists := map[string][]string{}
	set := func(name, v string) error {
		if _, dup := vals[name]; dup {
			return errBadJSON
		}
		vals[name] = v
		return nil
	}
	err := readObject(line, func(d *jsontext.Decoder, name string) (bool, error) {
		switch {
		case name == "id" && d.PeekKind() == '{':
			return true, readNested(d, "id.", func(n, v string) error {
				if zeekFields[n] {
					return set(n, v)
				}
				return nil
			})
		case name == "answers" || name == "TTLs":
			if d.PeekKind() != '[' {
				return false, nil
			}
			if _, dup := lists[name]; dup {
				return true, errBadJSON
			}
			l, err := readStringList(d, MaxAnswers)
			lists[name] = l
			return true, err
		case zeekFields[name]:
			v, ok, err := readScalar(d)
			if err != nil {
				return true, err
			}
			if ok {
				return true, set(name, v)
			}
			return true, nil
		}
		return false, nil
	}, unread)
	if err != nil {
		return zrow{}, err
	}
	return zrow{ts: vals["ts"], orig: vals["id.orig_h"], resp: vals["id.resp_h"], query: vals["query"], rcode: vals["rcode_name"],
		rejected: vals["rejected"], origBytes: vals["orig_bytes"], respBytes: vals["resp_bytes"],
		answers: lists["answers"], ttls: lists["TTLs"]}, nil
}

// readObject reads one JSON object from a line. handle is called for each
// member; it either reads the value and returns true, or returns false and the
// value is skipped. A duplicate member, invalid UTF-8 and trailing data are
// errors.
func readObject(line []byte, handle func(d *jsontext.Decoder, name string) (bool, error), unread func(string)) error {
	d := jsontext.NewDecoder(bytes.NewReader(line))
	if t, err := d.ReadToken(); err != nil || t.Kind() != '{' {
		return errBadJSON
	}
	for d.PeekKind() != '}' {
		t, err := d.ReadToken()
		if err != nil || t.Kind() != '"' {
			return errBadJSON
		}
		name := t.String()
		ok, err := handle(d, name)
		if err != nil {
			return err
		}
		if !ok {
			if unread != nil {
				unread(name)
			}
			if err := d.SkipValue(); err != nil {
				return errBadJSON
			}
		}
	}
	if _, err := d.ReadToken(); err != nil {
		return errBadJSON
	}
	if _, err := d.ReadToken(); !errors.Is(err, io.EOF) {
		return errBadJSON
	}
	return nil
}

// readNested reads the members of an object one level down.
func readNested(d *jsontext.Decoder, prefix string, put func(name, v string) error) error {
	if _, err := d.ReadToken(); err != nil {
		return errBadJSON
	}
	for d.PeekKind() != '}' {
		t, err := d.ReadToken()
		if err != nil || t.Kind() != '"' {
			return errBadJSON
		}
		name := t.String()
		v, ok, err := readScalar(d)
		if err != nil {
			return err
		}
		if ok {
			if err := put(prefix+name, v); err != nil {
				return err
			}
		}
	}
	if _, err := d.ReadToken(); err != nil {
		return errBadJSON
	}
	return nil
}

// readScalar reads a string, number or boolean. A null, an array or an object
// is skipped and reported as absent.
func readScalar(d *jsontext.Decoder) (string, bool, error) {
	switch d.PeekKind() {
	case '"', '0', 't', 'f':
		t, err := d.ReadToken()
		if err != nil {
			return "", false, errBadJSON
		}
		return t.String(), true, nil
	}
	if err := d.SkipValue(); err != nil {
		return "", false, errBadJSON
	}
	return "", false, nil
}

// readStringList reads an array of scalars, keeping at most n; other items
// are skipped.
func readStringList(d *jsontext.Decoder, n int) ([]string, error) {
	if _, err := d.ReadToken(); err != nil {
		return nil, errBadJSON
	}
	var out []string
	for d.PeekKind() != ']' {
		v, ok, err := readScalar(d)
		if err != nil {
			return nil, err
		}
		if len(out) < n {
			if ok {
				out = append(out, v)
			} else {
				out = append(out, "")
			}
		}
	}
	if _, err := d.ReadToken(); err != nil {
		return nil, errBadJSON
	}
	return out, nil
}

// zeekRow aggregates one row.
func (r *run) zeekRow(f *fileRun, line int, kind Kind, row zrow) error {
	f.lines = int64(line)
	r.counts.RowsRead++
	t, ok := anyTime(row.ts)
	if !r.seeTime(f, line, t, ok) {
		return nil
	}
	a, ok := ParseAddr(row.orig)
	if !ok {
		r.drop(f, DropBadAddress, line)
		return nil
	}
	if !r.scopeAddr(f, line, a) {
		return nil
	}
	if kind == ZeekConn {
		return r.zeekConn(f, line, t, a, row)
	}
	return r.zeekDNS(f, line, t, a, row)
}

func (r *run) zeekDNS(f *fileRun, line int, t time.Time, client netip.Addr, row zrow) error {
	if row.query == "" {
		r.drop(f, DropNoName, line)
		return nil
	}
	c, err := r.client(ClientAddress, client.String(), "")
	if err != nil {
		return err
	}
	name, ok := ValidName(row.query)
	if !ok || strings.Contains(row.query, "*") {
		r.drop(f, DropBadName, line)
		r.counts.NamesNotInList++
		return nil
	}
	nx := strings.EqualFold(row.rcode, "NXDOMAIN") || row.rejected == "T" || row.rejected == "true"
	entry, hit := r.opt.List.Match(name)
	if !hit {
		r.counts.NamesNotInList++
	}
	ei := int32(-1)
	if hit {
		ei = r.entryID(entry.Key)
		r.counts.RowsAI++
		d := usageDelta{events: 1}
		if nx {
			d = usageDelta{nx: 1}
		}
		if err := r.addUsage(c, entry, ViaDNS, t, d); err != nil {
			return err
		}
	}
	if nx {
		return nil
	}
	for i, ans := range row.answers {
		addr, ok := ParseAddr(ans)
		if !ok {
			continue
		}
		secs := int64(MinConnWindow)
		if i < len(row.ttls) {
			if v, err := strconv.ParseFloat(row.ttls[i], 64); err == nil && v > float64(secs) {
				secs = int64(min(v, MaxConnWindow))
			}
		}
		if err := r.conn.add(client, addr, ei, t.Unix(), min(secs, MaxConnWindow)); err != nil {
			return err
		}
	}
	return nil
}

func (r *run) zeekConn(f *fileRun, line int, t time.Time, client netip.Addr, row zrow) error {
	resp, ok := ParseAddr(row.resp)
	if !ok {
		r.drop(f, DropBadAddress, line)
		return nil
	}
	out, outOK := byteCount(row.origBytes)
	in, inOK := byteCount(row.respBytes)
	if !outOK || !inOK {
		r.counts.BytesUnknown++
	}
	entries := r.conn.at(client, resp, t.Unix())
	ai := map[int32]bool{}
	other := false
	for _, e := range entries {
		if e < 0 {
			other = true
		} else {
			ai[e] = true
		}
	}
	switch {
	case len(ai) == 0:
		return nil
	case len(ai) > 1 || other:
		r.counts.BytesUnattributed += out + in
		return nil
	}
	var key int32
	for e := range ai {
		key = e
	}
	entry, found := r.entryFor(key)
	if !found {
		return nil
	}
	c, err := r.client(ClientAddress, client.String(), "")
	if err != nil {
		return err
	}
	r.counts.RowsAI++
	return r.addUsage(c, entry, ViaConn, t, usageDelta{events: 1, out: out, in: in})
}

func (r *run) entryFor(id int32) (catalog.AIEntry, bool) {
	if id < 0 || int(id) >= len(r.entryKeys) {
		return catalog.AIEntry{}, false
	}
	return r.opt.List.Entry(r.entryKeys[id])
}

func byteCount(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}
