package parse

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"strconv"
)

// readCSV reads a CSV file with a header row into a list of maps, one per
// row, keyed by the header. A field past the header is keyed by its 1-based
// column number and the row is noted ragged. Repeated header names repeat
// the key, which the duplicate pass notes. Quoting is strict: a stray quote
// refuses the file rather than guess where a field ends.
func readCSV(data []byte, b *budget) (*Node, []Note) {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.ReuseRecord = false
	if !b.enter(1) || !b.node(1) {
		return nil, nil
	}
	defer b.leave()
	out := &Node{Kind: List, Line: 1, Col: 1}
	var header []string
	var notes []Note
	ragged := false
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			line := 0
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				line = pe.Line
			}
			b.stop(RefuseSyntax, line, "not CSV")
			return nil, nil
		}
		line, _ := r.FieldPos(0)
		if header == nil {
			header = make([]string, len(rec))
			for i, h := range rec {
				header[i], _ = b.str(h, line, 1)
			}
			continue
		}
		if !b.enter(line) || !b.node(line) {
			return nil, nil
		}
		row := &Node{Kind: Map, Line: line, Col: 1}
		for i, f := range rec {
			fl, fc := r.FieldPos(i)
			key := strconv.Itoa(i + 1)
			if i < len(header) {
				key = header[i]
			} else if !ragged {
				ragged = true
				notes = append(notes, Note{Reason: NoteRaggedRow, Line: fl, Col: fc})
			}
			v := b.scalar(String, f, fl, fc)
			if v == nil {
				return nil, nil
			}
			row.Entries = append(row.Entries, Entry{Key: key, Line: fl, Col: fc, Value: v})
		}
		b.leave()
		out.Items = append(out.Items, row)
	}
	return out, notes
}
