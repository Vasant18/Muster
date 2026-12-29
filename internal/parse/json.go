package parse

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"io"
	"strconv"
)

// readJSON reads strict JSON as a token stream. Duplicate names and invalid
// UTF-8 are let through by the decoder and recorded by this package, so an
// extra key cannot hide a file from the census.
func readJSON(data []byte, b *budget) (*Node, []Note) {
	r := &jsonReader{
		d:    jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)),
		data: data,
		b:    b,
	}
	n := r.value()
	if n == nil || b.fail != nil {
		return nil, nil
	}
	if _, err := r.d.ReadToken(); err != io.EOF {
		r.syntax(err, "more than one value in the file")
		return nil, nil
	}
	return n, nil
}

type jsonReader struct {
	d    *jsontext.Decoder
	data []byte
	b    *budget
	pos  lineCursor
}

// start is the offset of the next token: the decoder's offset is just after
// the previous token, so separators and white space are skipped here.
func (r *jsonReader) start() int {
	i := int(r.d.InputOffset())
	for i < len(r.data) {
		switch r.data[i] {
		case ' ', '\t', '\r', '\n', ',', ':':
			i++
			continue
		}
		break
	}
	return i
}

func (r *jsonReader) syntax(err error, fallback string) {
	msg, off := fallback, int(r.d.InputOffset())
	var se *jsontext.SyntacticError
	if errors.As(err, &se) {
		off = int(se.ByteOffset)
		if se.Err != nil {
			msg = se.Err.Error()
		}
	} else if err != nil && err != io.EOF {
		msg = err.Error()
	}
	if err == io.EOF || errors.Is(err, io.ErrUnexpectedEOF) {
		msg = "the file ends inside a value"
	}
	line, _ := r.pos.at(r.data, off)
	r.b.stop(RefuseSyntax, line, msg)
}

func (r *jsonReader) value() *Node {
	off := r.start()
	tok, err := r.d.ReadToken()
	if err != nil {
		r.syntax(err, "not JSON")
		return nil
	}
	line, col := r.pos.at(r.data, off)
	switch tok.Kind() {
	case '{':
		return r.object(line, col)
	case '[':
		return r.array(line, col)
	case '"':
		return r.b.scalar(String, tok.String(), line, col)
	case '0':
		return r.b.scalar(Number, tok.String(), line, col)
	case 't':
		return r.b.scalar(Bool, "true", line, col)
	case 'f':
		return r.b.scalar(Bool, "false", line, col)
	case 'n':
		return r.b.scalar(Null, "", line, col)
	}
	r.b.stop(RefuseSyntax, line, "unexpected "+strconv.Quote(tok.Kind().String()))
	return nil
}

func (r *jsonReader) object(line, col int) *Node {
	if !r.b.enter(line) || !r.b.node(line) {
		return nil
	}
	defer r.b.leave()
	m := &Node{Kind: Map, Line: line, Col: col}
	for {
		switch r.d.PeekKind() {
		case '}':
			if _, err := r.d.ReadToken(); err != nil {
				r.syntax(err, "bad end of object")
				return nil
			}
			return m
		case 0:
			_, err := r.d.ReadToken()
			r.syntax(err, "bad object")
			return nil
		}
		koff := r.start()
		kt, err := r.d.ReadToken()
		if err != nil {
			r.syntax(err, "bad object key")
			return nil
		}
		kl, kc := r.pos.at(r.data, koff)
		key, _ := r.b.str(kt.String(), kl, kc)
		v := r.value()
		if v == nil {
			return nil
		}
		m.Entries = append(m.Entries, Entry{Key: key, Line: kl, Col: kc, Value: v})
	}
}

func (r *jsonReader) array(line, col int) *Node {
	if !r.b.enter(line) || !r.b.node(line) {
		return nil
	}
	defer r.b.leave()
	l := &Node{Kind: List, Line: line, Col: col}
	for {
		switch r.d.PeekKind() {
		case ']':
			if _, err := r.d.ReadToken(); err != nil {
				r.syntax(err, "bad end of array")
				return nil
			}
			return l
		case 0:
			_, err := r.d.ReadToken()
			r.syntax(err, "bad array")
			return nil
		}
		v := r.value()
		if v == nil {
			return nil
		}
		l.Items = append(l.Items, v)
	}
}
