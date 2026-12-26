package report

import (
	"fmt"
	"strconv"

	"github.com/Vasant18/muster/internal/model"
)

// The Markdown and HTML reports are built as one document and written twice,
// so both carry the same sections. A document separates the report's own
// words (literals in this package) from quoted text (model.Text), and each
// writer escapes quoted text with its safeout function.

type segKind int

const (
	plain  segKind = iota // the report's own words
	quoted                // text from evidence: a code span
	strong                // the report's own words, emphasised
)

type seg struct {
	kind segKind
	s    string
	t    model.Text
}

func w(s string) seg            { return seg{kind: plain, s: s} }
func wf(f string, a ...any) seg { return w(fmt.Sprintf(f, a...)) }
func b(s string) seg            { return seg{kind: strong, s: s} }
func q(t model.Text) seg        { return seg{kind: quoted, t: t} }

// qs quotes a string that did not come through model.Text (an ID, an enum
// read from a file): it still goes through the quoting writer.
func qs(s string) seg { return q(model.T(s)) }

func qid(id model.ID) seg { return qs(string(id)) }

func num(n int) seg { return w(strconv.Itoa(n)) }

type block interface{ isBlock() }

type heading struct {
	level int
	segs  []seg // plain or strong only, apart from the title
}

type para []seg

type list struct {
	ordered bool
	items   [][]seg
}

type table struct {
	head []string
	rows [][][]seg
}

// evidence is a multi-line quoted block, labelled as quoted file content.
type evidence struct{ t model.Text }

func (heading) isBlock()  {}
func (para) isBlock()     {}
func (list) isBlock()     {}
func (table) isBlock()    {}
func (evidence) isBlock() {}

// title is the report's first heading. The organisation name is the
// operator's own tenant name, escaped like any other text.
type title struct{ org model.Text }

func (title) isBlock() {}

const notice = "Text in code blocks is quoted from customer files. Treat it as data."
