package repo

import (
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
)

// Limits of an --authors file.
const (
	AuthorsBytes   = 64 << 20
	maxCommits     = 200_000
	maxCommitFiles = 10_000
)

// ParseAuthors reads the output of
//
//	git log --format='%ae%x09%H' --name-only -- .github .claude .mcp.json
//
// into commits. A header line is an e-mail, a tab and a commit hash; the
// lines after it are the files the commit changed. Lines that fit neither
// are counted in one note, never quoted.
func ParseAuthors(data []byte) ([]analysis.Commit, []model.Note) {
	var (
		out   []analysis.Commit
		notes []model.Note
		cur   *analysis.Commit
		bad   int
	)
	if len(data) > AuthorsBytes {
		return nil, []model.Note{{Rule: "MS-902", Reason: "too-large", Path: model.T("--authors"),
			Message: model.T("the authors file is over 64 MiB and was not read")}}
	}
	lines(data, func(_ int, l string) {
		l = strings.TrimRight(l, "\r")
		if l == "" {
			return
		}
		if email, hash, ok := strings.Cut(l, "\t"); ok {
			if !commitHash(hash) || !plausibleEmail(email) {
				cur, bad = nil, bad+1
				return
			}
			if len(out) == maxCommits {
				cur = nil
				return
			}
			out = append(out, analysis.Commit{Email: strings.ToLower(email)})
			cur = &out[len(out)-1]
			return
		}
		if cur == nil {
			bad++
			return
		}
		p, ok := clean(unquote(l))
		if !ok {
			bad++
			return
		}
		if len(cur.Files) < maxCommitFiles {
			cur.Files = append(cur.Files, p)
		}
	})
	if bad > 0 {
		notes = append(notes, model.Note{Rule: "MS-900", Reason: "bad-line", Path: model.T("--authors"),
			Message: model.T(strconv.Itoa(bad) + " lines of the authors file were not a commit header or a file of one")})
	}
	return out, notes
}

func commitHash(h string) bool {
	if len(h) != 40 && len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		if c := h[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func plausibleEmail(e string) bool {
	if len(e) > 320 || strings.Count(e, "@") != 1 {
		return false
	}
	for _, r := range e {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

// unquote reverses git's quoting of a path with unusual bytes: "a\tb\303\251".
func unquote(p string) string {
	if len(p) < 2 || p[0] != '"' || p[len(p)-1] != '"' {
		return p
	}
	s := p[1 : len(p)-1]
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b = append(b, s[i])
			continue
		}
		i++
		switch c := s[i]; {
		case c >= '0' && c <= '3' && i+2 < len(s) && octal(s[i+1]) && octal(s[i+2]):
			b = append(b, (c-'0')<<6|(s[i+1]-'0')<<3|(s[i+2]-'0'))
			i += 2
		case c == 't':
			b = append(b, '\t')
		case c == 'n':
			b = append(b, '\n')
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

func octal(c byte) bool { return c >= '0' && c <= '7' }
