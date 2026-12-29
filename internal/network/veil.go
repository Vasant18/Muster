package network

import (
	"encoding/json/jsontext"
	"strconv"
	"strings"
	"time"
)

var veilFormats = map[string]bool{"anthropic": true, "openai": true}

// readVeil reads a VEIL audit log: one JSON object per line. A line names no
// host and no domain; the plane is the operator's claim in --source. The key,
// path, arguments, note and rule are never read.
func (r *run) readVeil(f *fileRun, s *stream) error {
	_, planeName, _ := strings.Cut(r.opt.Source, ":")
	plane, err := r.client(ClientPlane, planeName, "")
	if err != nil {
		return err
	}
	nonEmpty, sawObject := int64(0), false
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
		nonEmpty++
		f.rows++
		if tooLong {
			r.drop(f, DropLineTooLong, n)
			continue
		}
		if !validUTF8(line) {
			r.drop(f, DropBadEncoding, n)
			continue
		}
		var v veilLine
		if err := parseVeil(line, &v, func(n string) { r.unreadField(f, n) }); err != nil {
			r.drop(f, DropBadJSON, n)
			continue
		}
		sawObject = true
		if err := r.veilRow(f, n, plane, v); err != nil {
			return err
		}
	}
	if f.rows > 0 && !sawObject {
		return refuse(CodeWrongKind, f.name, "no line is a JSON object with the fields of a VEIL audit line")
	}
	if nonEmpty == VeilDefaultLimit || nonEmpty == VeilMaxLimit {
		f.partial = true
		r.partials[PartialVeilLimit] = true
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

type veilLine struct {
	ts                          string
	action, kind, format, model string
	server, agent               string
	dropped                     string
	findings                    []FindingKind
}

func parseVeil(line []byte, v *veilLine, unread func(string)) error {
	return readObject(line, func(d *jsontext.Decoder, name string) (bool, error) {
		str := func(dst *string) (bool, error) {
			x, ok, err := readScalar(d)
			if ok {
				*dst = x
			}
			return true, err
		}
		switch name {
		case "ts_ms":
			return str(&v.ts)
		case "action":
			return str(&v.action)
		case "kind":
			return str(&v.kind)
		case "format":
			return str(&v.format)
		case "model":
			return str(&v.model)
		case "server":
			return str(&v.server)
		case "agent":
			return str(&v.agent)
		case "audit_dropped":
			return str(&v.dropped)
		case "findings":
			if d.PeekKind() != '[' {
				return false, nil
			}
			return true, readFindings(d, v)
		}
		return false, nil
	}, unread)
}

func readFindings(d *jsontext.Decoder, v *veilLine) error {
	if _, err := d.ReadToken(); err != nil {
		return errBadJSON
	}
	for d.PeekKind() != ']' {
		if d.PeekKind() != '{' {
			if err := d.SkipValue(); err != nil {
				return errBadJSON
			}
			continue
		}
		var kind, count string
		if _, err := d.ReadToken(); err != nil {
			return errBadJSON
		}
		for d.PeekKind() != '}' {
			t, err := d.ReadToken()
			if err != nil || t.Kind() != '"' {
				return errBadJSON
			}
			switch t.String() {
			case "kind":
				if kind, _, err = readScalar(d); err != nil {
					return err
				}
			case "count":
				if count, _, err = readScalar(d); err != nil {
					return err
				}
			default:
				if err := d.SkipValue(); err != nil {
					return errBadJSON
				}
			}
		}
		if _, err := d.ReadToken(); err != nil {
			return errBadJSON
		}
		if len(v.findings) < MaxFindingKinds {
			c, _ := strconv.ParseInt(count, 10, 64)
			v.findings = append(v.findings, FindingKind{Kind: kind, Count: max(c, 0)})
		}
	}
	if _, err := d.ReadToken(); err != nil {
		return errBadJSON
	}
	return nil
}

var veilRefused = map[string]bool{"refused": true, "limited": true, "blocked": true, "held_back": true, "shield_denied": true, "shield_held": true}

func (r *run) veilRow(f *fileRun, line int, plane *clientAgg, v veilLine) error {
	r.counts.RowsRead++
	if v.action == "" {
		r.drop(f, DropBadJSON, line)
		return nil
	}
	ms, err := strconv.ParseInt(v.ts, 10, 64)
	t := time.UnixMilli(ms).UTC()
	if err != nil || ms < 0 {
		return dropTime(r, f, line)
	}
	if !r.seeTime(f, line, t, true) {
		return nil
	}
	if d, err := strconv.ParseInt(v.dropped, 10, 64); err == nil && d > 0 {
		r.partials[PartialVeilDropped] = true
		f.partial = true
	}
	agent := ""
	if a, ok := ValidIdent(v.agent); ok && (r.opt.IsSecretLike == nil || !r.opt.IsSecretLike(a)) {
		agent = a
	}
	k := govKey{plane.key, agent, day(t)}
	g := r.gov[k]
	if g == nil {
		if len(r.gov) >= lim.governed {
			return refuse(CodeTooLarge, "", "more than %d governed rows", lim.governed)
		}
		g = &govAgg{formats: map[string]bool{}, kinds: map[string]int64{}}
		r.gov[k] = g
	}
	g.calls++
	switch {
	case strings.HasPrefix(v.action, "would_"):
		g.monitor++
	case veilRefused[v.action]:
		g.refused++
	case v.action == "redacted":
		g.redacted++
	}
	if veilFormats[v.format] {
		g.formats[v.format] = true
	}
	if m := plainModel(cutUTF8(v.model, 100)); m != "" && (r.opt.IsSecretLike == nil || !r.opt.IsSecretLike(m)) {
		g.models.add(m, MaxGovernedNames)
	}
	if v.kind == "mcp" {
		if m := plainModel(cutUTF8(v.server, 100)); m != "" && (r.opt.IsSecretLike == nil || !r.opt.IsSecretLike(m)) {
			g.servers.add(m, MaxGovernedNames)
		}
	}
	for _, fk := range v.findings {
		kind := strings.ToLower(fk.Kind)
		if kind == "" || len(kind) > 64 || !findingKind(kind) {
			continue
		}
		if _, ok := g.kinds[kind]; !ok && len(g.kinds) >= MaxFindingKinds {
			continue
		}
		g.kinds[kind] += fk.Count
	}
	return nil
}

func dropTime(r *run, f *fileRun, line int) error {
	r.drop(f, DropBadTime, line)
	return nil
}

func findingKind(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// plainModel keeps a model or server name that is plain ASCII, as such names
// are, and drops anything else.
func plainModel(s string) string {
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._:/@+-", c) >= 0) {
			return ""
		}
	}
	return s
}
