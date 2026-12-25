package safeout

import (
	"encoding/csv"
	"html"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// HTML is for HTML text and quoted attribute values: the terminal rules, then
// html.EscapeString (< > & ' "). Never use it inside <script>, <style>, a URL
// or an unquoted attribute.
func HTML(t model.Text) string { return html.EscapeString(Term(t)) }

// HTMLLines is HTML with "\n" kept, for a <pre> block.
func HTMLLines(t model.Text) string { return html.EscapeString(TermLines(t)) }

// Attr is HTML for a quoted attribute value such as title="...".
func Attr(t model.Text) string { return HTML(t) }

// MD is for Markdown prose and table cells, on one line. Line breaks become
// spaces, invisible runes are escaped as in Term, and every ASCII punctuation
// character is backslash-escaped. That covers emphasis, links, images, HTML,
// entities (&), autolinks (: . @), tables (|), math ($) and every block start
// (# > - + = * digits followed by "."); a leading space is written as an
// entity so the text cannot start an indented code block.
func MD(t model.Text) string {
	s := Term(model.T(oneLine(t.Raw())))
	var b strings.Builder
	lead := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case lead && c == ' ':
			b.WriteString("&#32;")
			continue
		case isASCIIPunct(c):
			b.WriteByte('\\')
		}
		lead = false
		b.WriteByte(c)
	}
	return b.String()
}

func isASCIIPunct(c byte) bool {
	return c >= '!' && c <= '/' || c >= ':' && c <= '@' || c >= '[' && c <= '`' || c >= '{' && c <= '~'
}

// MDCode is an inline code span for Markdown prose: the terminal rules on
// one line, inside a backtick fence longer than any backtick run in the text.
// Do not use it in a table: see MDCodeCell.
func MDCode(t model.Text) string { return codeSpan(Term(model.T(oneLine(t.Raw()))), false) }

// MDCodeCell is MDCode for a GFM table cell, where "|" ends the cell even
// inside code and must be written "\|".
func MDCodeCell(t model.Text) string { return codeSpan(Term(model.T(oneLine(t.Raw()))), true) }

func codeSpan(s string, cell bool) string {
	if s == "" {
		return ""
	}
	if cell {
		s = strings.ReplaceAll(s, "|", `\|`)
	}
	fence := strings.Repeat("`", longestRun(s, '`')+1)
	// one space each side keeps a backtick at either end apart from the fence;
	// CommonMark strips exactly that space again.
	return fence + " " + s + " " + fence
}

// MDFence is a fenced code block for multi-line evidence, closing fence and
// final newline included. The fence is longer than any backtick run in the text.
func MDFence(t model.Text) string {
	s := TermLines(model.T(strings.ReplaceAll(t.Raw(), "\r\n", "\n")))
	fence := strings.Repeat("`", max(3, longestRun(s, '`')+1))
	return fence + "\n" + s + "\n" + fence + "\n"
}

func longestRun(s string, c byte) int {
	best, n := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			n++
			best = max(best, n)
		} else {
			n = 0
		}
	}
	return best
}

// CSV is one cell value for encoding/csv, which does the quoting. It is on one
// line with invisible runes escaped, and a value that a spreadsheet would run
// as a formula (first non-blank character = + - @, or a tab or CR) gets a
// leading "'".
func CSV(t model.Text) string {
	s := Term(t)
	if formulaStart(s) || formulaStart(t.Raw()) {
		return "'" + s
	}
	return s
}

func formulaStart(s string) bool {
	s = strings.TrimLeft(s, " ")
	return s != "" && strings.IndexByte("=+-@\t\r", s[0]) >= 0
}

// CSVLine writes one CSV record of cells, each through CSV, ending in "\n".
func CSVLine(cells ...model.Text) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	rec := make([]string, len(cells))
	for i, c := range cells {
		rec[i] = CSV(c)
	}
	_ = w.Write(rec) // a strings.Builder does not fail
	w.Flush()
	return b.String()
}
