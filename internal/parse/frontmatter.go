package parse

import (
	"bytes"
)

// FrontMatter reads the YAML front matter of a Markdown file (a skill or an
// instruction file). Only the first lim.MaxBytes are read, as for scanning:
// a longer file is cut, not refused, and the tree carries a "cut" note. It
// also returns the body after the front matter, from the bytes read. A file
// with no front matter gives an empty map and a "no-front-matter" note.
func ReadFrontMatter(data []byte, lim Limits) (Result, []byte) {
	lim = lim.withDefaults()
	cut := len(data) > lim.MaxBytes
	if cut {
		data = data[:lim.MaxBytes]
	}
	res := Parse(FrontMatter, data, lim)
	if cut && res.Tree != nil {
		res.Tree.Notes = append(res.Tree.Notes, Note{Reason: NoteCut})
	}
	_, body, _ := SplitFrontMatter(bytes.TrimPrefix(data, bom))
	return res, body
}

// SplitFrontMatter splits data into the front matter (without its fence
// lines) and the body. The opening fence is a first line of "---"; the
// closing fence is a line of "---" or "...". ok is false when there is no
// opening fence or no closing fence; then body is all of data.
func SplitFrontMatter(data []byte) (front, body []byte, ok bool) {
	first, rest, found := bytes.Cut(data, []byte{'\n'})
	if !found || !isFence(first, false) {
		return nil, data, false
	}
	off := len(first) + 1
	for len(rest) > 0 {
		line, next, _ := bytes.Cut(rest, []byte{'\n'})
		if isFence(line, true) {
			end := off + len(line)
			if end < len(data) {
				end++
			}
			return data[len(first)+1 : off], data[end:], true
		}
		off += len(line) + 1
		rest = next
	}
	return nil, data, false
}

func isFence(line []byte, closing bool) bool {
	line = bytes.TrimRight(line, " \t\r")
	return string(line) == "---" || closing && string(line) == "..."
}

// readFrontMatter parses the front matter as YAML. The opening fence line is
// kept as an empty line so YAML line numbers match the file.
func readFrontMatter(data []byte, b *budget) (*Node, []Note) {
	first, _, _ := bytes.Cut(data, []byte{'\n'})
	if !isFence(first, false) {
		return &Node{Kind: Map, Line: 1, Col: 1}, []Note{{Reason: NoteNoFrontMatter, Line: 1, Col: 1}}
	}
	front, _, ok := SplitFrontMatter(data)
	if !ok {
		b.stop(RefuseSyntax, 1, "the front matter is not closed")
		return nil, nil
	}
	src := make([]byte, 0, len(front)+1)
	src = append(src, '\n')
	src = append(src, front...)
	root, notes := readYAML(src, b)
	if root != nil && root.Kind == Null {
		root = &Node{Kind: Map, Line: 2, Col: 1}
	}
	return root, notes
}
