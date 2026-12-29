package lowcode

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

// xel is one element of a Salesforce metadata file: its name, its text and its
// children. Attributes are not kept.
type xel struct {
	name string
	text string
	kids []*xel
}

func (x *xel) child(name string) *xel {
	if x == nil {
		return nil
	}
	for _, k := range x.kids {
		if k.name == name {
			return k
		}
	}
	return nil
}

func (x *xel) children(name string) []*xel {
	if x == nil {
		return nil
	}
	var out []*xel
	for _, k := range x.kids {
		if k.name == name {
			out = append(out, k)
		}
	}
	return out
}

// val is the text of the first child with the name.
func (x *xel) val(name string) string {
	if c := x.child(name); c != nil {
		return strings.TrimSpace(c.text)
	}
	return ""
}

// firstText is the first text found in an element or below it.
func (x *xel) firstText() string {
	if t := strings.TrimSpace(x.text); t != "" {
		return t
	}
	for _, k := range x.kids {
		if t := k.firstText(); t != "" {
			return t
		}
	}
	return ""
}

var (
	errXMLDoctype = errors.New("a document type is not accepted")
	errXMLDeep    = errors.New("nested too deeply")
	errXMLMany    = errors.New("too many elements")
)

// parseXML reads a metadata file as data. A document type is refused whole:
// no entity is declared, expanded or fetched, and Go's decoder expands none
// but the five built in. Text over MaxString is cut and counted.
func parseXML(data []byte) (root *xel, cut int, err error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	var stack []*xel
	count := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, cut, err
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, cut, errXMLDoctype
		case xml.StartElement:
			count++
			if count > MaxJSONNodes {
				return nil, cut, errXMLMany
			}
			if len(stack) >= MaxNesting {
				return nil, cut, errXMLDeep
			}
			el := &xel{name: t.Name.Local}
			if len(stack) > 0 {
				p := stack[len(stack)-1]
				p.kids = append(p.kids, el)
			} else if root == nil {
				root = el
			} else {
				return nil, cut, errors.New("more than one root element")
			}
			stack = append(stack, el)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if len(stack) > 0 {
				el := stack[len(stack)-1]
				if len(el.text) < MaxString {
					el.text += string(t)
					if len(el.text) > MaxString {
						el.text = cutUTF8(el.text, MaxString)
						cut++
					}
				}
			}
		}
	}
	if root == nil {
		return nil, cut, errors.New("no element")
	}
	return root, cut, nil
}
