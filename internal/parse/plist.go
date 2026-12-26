package parse

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

const (
	maxPlistDepth = 32
	maxPlistNodes = 100_000
)

var (
	errDepth  = errors.New("depth")
	errNodes  = errors.New("budget")
	errFormat = errors.New("syntax")
)

type plistReader struct {
	d     *xml.Decoder
	nodes int
}

// PropertyList reads an XML property list into a tree. No external or
// declared entity is expanded.
func PropertyList(data []byte) (*Node, error) {
	r := &plistReader{d: xml.NewDecoder(bytes.NewReader(data))}
	var root *Node
	for {
		t, err := r.d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errFormat
		}
		s, ok := t.(xml.StartElement)
		if !ok || s.Name.Local == "plist" {
			continue
		}
		if root != nil {
			return nil, errFormat
		}
		if root, err = r.value(s, 0); err != nil {
			return nil, err
		}
	}
	if root == nil {
		return nil, errFormat
	}
	return root, nil
}

// child gives the next element inside the current one, nil at its end.
func (r *plistReader) child() (*xml.StartElement, error) {
	for {
		t, err := r.d.Token()
		if err != nil {
			return nil, errFormat
		}
		switch t := t.(type) {
		case xml.StartElement:
			return &t, nil
		case xml.EndElement:
			return nil, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return nil, errFormat
			}
		}
	}
}

func (r *plistReader) text() (string, error) {
	var b strings.Builder
	for {
		t, err := r.d.Token()
		if err != nil {
			return "", errFormat
		}
		switch t := t.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			return b.String(), nil
		case xml.StartElement:
			return "", errFormat
		}
	}
}

func (r *plistReader) value(s xml.StartElement, depth int) (*Node, error) {
	if depth > maxPlistDepth {
		return nil, errDepth
	}
	if r.nodes++; r.nodes > maxPlistNodes {
		return nil, errNodes
	}
	line, col := r.d.InputPos()
	n := &Node{Line: line, Col: col}
	switch s.Name.Local {
	case "dict":
		n.Kind = Map
		for {
			c, err := r.child()
			if err != nil || c == nil {
				return n, err
			}
			if c.Name.Local != "key" {
				return nil, errFormat
			}
			e := Entry{}
			e.Line, e.Col = r.d.InputPos()
			if e.Key, err = r.text(); err != nil {
				return nil, err
			}
			if c, err = r.child(); err != nil || c == nil {
				return nil, errFormat
			}
			if e.Value, err = r.value(*c, depth+1); err != nil {
				return nil, err
			}
			n.Entries = append(n.Entries, e)
		}
	case "array":
		n.Kind = List
		for {
			c, err := r.child()
			if err != nil || c == nil {
				return n, err
			}
			v, err := r.value(*c, depth+1)
			if err != nil {
				return nil, err
			}
			n.Items = append(n.Items, v)
		}
	case "string", "data", "date":
		n.Kind = String
	case "integer", "real":
		n.Kind = Number
	case "true", "false":
		n.Kind, n.Value = Bool, s.Name.Local
		_, err := r.text()
		return n, err
	default:
		return nil, errFormat
	}
	var err error
	n.Value, err = r.text()
	return n, err
}
