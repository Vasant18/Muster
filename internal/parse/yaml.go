package parse

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// readYAML decodes into yaml.Node only, so the library never expands an
// alias; this adapter expands them itself under the alias, node and depth
// budgets and refuses an alias that points into its own anchor.
func readYAML(data []byte, b *budget) (*Node, []Note) {
	count := 0
	for i, c := range data {
		switch c {
		case '[', '{', ',', '-', ':', '?', '\n', '*':
			count++
		}
		if i%4096 == 0 && !b.tick(0) {
			return nil, nil
		}
	}
	if !b.structure(count, 0) {
		return nil, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return b.scalar(Null, "", 1, 1), nil
		}
		b.stop(RefuseSyntax, yamlLine(err), "not YAML: "+yamlMessage(err))
		return nil, nil
	}
	y := &yamlReader{b: b, open: map[*yaml.Node]bool{}}
	var root *Node
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		root = y.convert(doc.Content[0])
	} else {
		root = b.scalar(Null, "", doc.Line, doc.Column)
	}
	var next yaml.Node
	if err := dec.Decode(&next); !errors.Is(err, io.EOF) {
		y.notes = append(y.notes, Note{Reason: NoteMoreDocuments, Line: next.Line, Col: next.Column})
	}
	return root, y.notes
}

type yamlReader struct {
	b       *budget
	open    map[*yaml.Node]bool // anchors being expanded on the current path
	notes   []Note
	aliased bool
	merged  bool
	complex bool
}

func (y *yamlReader) convert(n *yaml.Node) *Node {
	if y.b.fail != nil {
		return nil
	}
	switch n.Kind {
	case yaml.AliasNode:
		return y.alias(n)
	case yaml.ScalarNode:
		return y.scalar(n)
	case yaml.SequenceNode:
		return y.sequence(n)
	case yaml.MappingNode:
		return y.mapping(n)
	case yaml.DocumentNode:
		if len(n.Content) > 0 {
			return y.convert(n.Content[0])
		}
		return y.b.scalar(Null, "", n.Line, n.Column)
	}
	y.b.stop(RefuseSyntax, n.Line, "an unknown YAML node")
	return nil
}

func (y *yamlReader) alias(n *yaml.Node) *Node {
	if !y.b.alias(n.Line) {
		return nil
	}
	if !y.aliased {
		y.aliased = true
		y.notes = append(y.notes, Note{Reason: NoteAlias, Line: n.Line, Col: n.Column})
	}
	t := n.Alias
	if t == nil || y.open[t] {
		y.b.stop(RefuseCycle, n.Line, "an alias points into its own anchor")
		return nil
	}
	y.open[t] = true
	defer delete(y.open, t)
	return y.convert(t)
}

func (y *yamlReader) scalar(n *yaml.Node) *Node {
	switch n.ShortTag() {
	case "!!null":
		return y.b.scalar(Null, "", n.Line, n.Column)
	case "!!bool":
		v := "false"
		if strings.EqualFold(n.Value, "true") {
			v = "true"
		}
		return y.b.scalar(Bool, v, n.Line, n.Column)
	case "!!int", "!!float":
		return y.b.scalar(Number, n.Value, n.Line, n.Column)
	}
	return y.b.scalar(String, n.Value, n.Line, n.Column)
}

func (y *yamlReader) sequence(n *yaml.Node) *Node {
	if !y.b.enter(n.Line) || !y.b.node(n.Line) {
		return nil
	}
	defer y.b.leave()
	out := &Node{Kind: List, Line: n.Line, Col: n.Column}
	for _, c := range n.Content {
		v := y.convert(c)
		if v == nil {
			return nil
		}
		out.Items = append(out.Items, v)
	}
	return out
}

func (y *yamlReader) mapping(n *yaml.Node) *Node {
	if !y.b.enter(n.Line) || !y.b.node(n.Line) {
		return nil
	}
	defer y.b.leave()
	out := &Node{Kind: Map, Line: n.Line, Col: n.Column}
	var merges []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind == yaml.ScalarNode && k.ShortTag() == "!!merge" {
			merges = append(merges, v)
			continue
		}
		key, ok := y.key(k)
		if !ok {
			return nil
		}
		val := y.convert(v)
		if val == nil {
			return nil
		}
		out.Entries = append(out.Entries, Entry{Key: key, Line: k.Line, Col: k.Column, Value: val})
	}
	for _, m := range merges {
		if !y.merge(out, m) {
			return nil
		}
	}
	return out
}

// key reads a mapping key. An alias key is followed; a list or map key is
// kept as "" and noted, since no reader the tools use can match it.
func (y *yamlReader) key(k *yaml.Node) (string, bool) {
	for k.Kind == yaml.AliasNode {
		if !y.b.alias(k.Line) {
			return "", false
		}
		if k.Alias == nil || k.Alias == k {
			y.b.stop(RefuseCycle, k.Line, "an alias points into its own anchor")
			return "", false
		}
		k = k.Alias
	}
	if !y.b.tick(k.Line) {
		return "", false
	}
	if k.Kind != yaml.ScalarNode {
		if !y.complex {
			y.complex = true
			y.notes = append(y.notes, Note{Reason: NoteComplexKey, Line: k.Line, Col: k.Column})
		}
		return "", true
	}
	s, _ := y.b.str(k.Value, k.Line, k.Column)
	return s, true
}

// merge applies a "<<" value: keys the map does not set itself are added
// after its own keys, earlier sources first.
func (y *yamlReader) merge(out *Node, m *yaml.Node) bool {
	if !y.merged {
		y.merged = true
		y.notes = append(y.notes, Note{Reason: NoteMergeKey, Line: m.Line, Col: m.Column})
	}
	src := y.convert(m)
	if src == nil {
		return false
	}
	var sources []*Node
	switch src.Kind {
	case Map:
		sources = []*Node{src}
	case List:
		sources = src.Items
	default:
		y.b.stop(RefuseSyntax, m.Line, "a merge key needs a map or a list of maps")
		return false
	}
	for _, s := range sources {
		if s.Kind != Map {
			y.b.stop(RefuseSyntax, m.Line, "a merge key needs a map or a list of maps")
			return false
		}
		for _, e := range s.Entries {
			if !out.Has(e.Key) {
				out.Entries = append(out.Entries, e)
			}
		}
	}
	return true
}

var yamlLineRE = regexp.MustCompile(`line (\d+)`)

func yamlLine(err error) int {
	if m := yamlLineRE.FindStringSubmatch(err.Error()); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// yamlMessage keeps the library's reason but not any quoted file content.
func yamlMessage(err error) string {
	msg := strings.TrimPrefix(err.Error(), "yaml: ")
	if i := strings.IndexAny(msg, "\"'`"); i >= 0 {
		msg = strings.TrimSpace(msg[:i])
	}
	if len(msg) > 120 {
		msg = msg[:120]
	}
	return msg
}
