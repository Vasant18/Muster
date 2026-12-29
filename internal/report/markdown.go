package report

import (
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/safeout"
)

// Markdown is report.md. d is the change since the previous census, or nil
// for a tenant's first census; cat gives standards labels (nil: built-in).
func Markdown(s Snapshot, d *Diff, cat *catalog.Catalog) []byte {
	return writeMD(newView(s, cat).document(d))
}

func writeMD(doc []block) []byte {
	var o strings.Builder
	for i, bl := range doc {
		if i > 0 {
			o.WriteByte('\n')
		}
		switch x := bl.(type) {
		case title:
			o.WriteString("# Agent census: " + safeout.MD(x.org) + "\n")
		case clientTitle:
			o.WriteString("# Security summary: " + safeout.MD(x.org) + "\n")
			if !x.msp.IsZero() {
				o.WriteString("\nPrepared by " + safeout.MD(x.msp) + ".\n")
			}
		case heading:
			o.WriteString(strings.Repeat("#", x.level) + " " + mdSegs(x.segs, false) + "\n")
		case para:
			o.WriteString(mdSegs(x, false) + "\n")
		case list:
			for n, it := range x.items {
				if x.ordered {
					o.WriteString(itoa(n+1) + ". ")
				} else {
					o.WriteString("- ")
				}
				o.WriteString(mdSegs(it, false) + "\n")
			}
		case table:
			o.WriteString("|" + strings.Join(cellsOf(x.head), "|") + "|\n|")
			o.WriteString(strings.Repeat("---|", len(x.head)) + "\n")
			for _, r := range x.rows {
				cells := make([]string, len(x.head))
				for i := range cells {
					if i < len(r) {
						cells[i] = " " + mdSegs(r[i], true) + " "
					}
				}
				o.WriteString("|" + strings.Join(cells, "|") + "|\n")
			}
		case evidence:
			o.WriteString("File content, quoted:\n\n" + safeout.MDFence(x.t))
		}
	}
	return []byte(o.String())
}

func cellsOf(head []string) []string {
	out := make([]string, len(head))
	for i, h := range head {
		out[i] = " " + h + " "
		if h == "" {
			out[i] = " "
		}
	}
	return out
}

// mdSegs writes one line of segments. In a table cell a code span must
// escape "|", which GFM reads as a cell border even inside code.
func mdSegs(segs []seg, cell bool) string {
	var o strings.Builder
	for _, s := range segs {
		switch s.kind {
		case plain:
			o.WriteString(s.s)
		case strong:
			o.WriteString("**" + s.s + "**")
		case quoted:
			switch {
			case s.t.IsZero():
				o.WriteString("(empty)")
			case cell:
				o.WriteString(safeout.MDCodeCell(s.t))
			default:
				o.WriteString(safeout.MDCode(s.t))
			}
		}
	}
	return o.String()
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}
