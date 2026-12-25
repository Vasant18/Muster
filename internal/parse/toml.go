package parse

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"

	toml "github.com/pelletier/go-toml/v2"
)

// readTOML checks nesting with a scan of its own first, because the library
// has no depth limit, then decodes into a map. The library refuses repeated
// keys and tables, so a TOML tree never holds a repeated key. It keeps no
// positions: every node has line 0.
func readTOML(data []byte, b *budget) (*Node, []Note) {
	if !tomlScan(data, b) {
		return nil, nil
	}
	var m map[string]any
	if err := toml.Unmarshal(data, &m); err != nil {
		line := 0
		var de *toml.DecodeError
		if errors.As(err, &de) {
			line, _ = de.Position()
		}
		b.stop(RefuseSyntax, line, "not TOML")
		return nil, nil
	}
	return tomlValue(m, b), nil
}

// tomlScan bounds the nesting a TOML file can build: the root table, the
// segments of the current table header, plus the segments of each dotted key on the path,
// plus open brackets and braces. It counts outside strings and comments and
// may count high, never low. It also counts structure characters outside
// strings for the memory guard.
func tomlScan(data []byte, b *budget) bool {
	header := 0
	open := []byte{0} // 0 at the top level, then '[' or '{' for each open bracket
	dots := []int{0}  // dotted-key segments at each level
	inKey := true     // reading a key, not a value
	line := 1
	check := func() bool {
		d := 1 + header + len(open) - 1 // the root table is a level
		for _, n := range dots {
			d += n
		}
		if d > b.lim.MaxDepth {
			b.stop(RefuseDepth, line, "nested deeper than "+strconv.Itoa(b.lim.MaxDepth))
			return false
		}
		return true
	}
	top := func() byte { return open[len(open)-1] }
	count := 0
	for i := 0; i < len(data); i++ {
		if !b.tick(line) {
			return false
		}
		c := data[i]
		switch c {
		case ',', '=', '[', '{', '.':
			count++
		}
		switch {
		case c == '\n':
			line++
			if top() == 0 {
				inKey, dots[0] = true, 0
			}
		case c == '#':
			for i+1 < len(data) && data[i+1] != '\n' {
				i++
			}
		case c == '"' || c == '\'':
			j := tomlStringEnd(data, i)
			line += countNewlines(data[i:j])
			i = j - 1
		case inKey && top() == 0 && c == '[':
			// a table header: [a.b] or [[a.b]]
			j := i + 1
			segs := 1
			if j < len(data) && data[j] == '[' {
				segs++
			}
			for ; j < len(data) && data[j] != ']' && data[j] != '\n'; j++ {
				switch data[j] {
				case '.':
					segs++
				case '"', '\'':
					j = tomlStringEnd(data, j) - 1
				}
			}
			header = segs
			count += segs
			if !check() {
				return false
			}
			for j < len(data) && data[j] == ']' {
				j++
			}
			i = j - 1
		case inKey && c == '.':
			dots[len(dots)-1]++
			if !check() {
				return false
			}
		case c == '=':
			inKey = false
		case c == '[' || c == '{':
			open = append(open, c)
			dots = append(dots, 0)
			inKey = c == '{'
			if !check() {
				return false
			}
		case c == ']' || c == '}':
			if len(open) > 1 {
				open, dots = open[:len(open)-1], dots[:len(dots)-1]
			}
		case c == ',':
			if top() == '{' {
				inKey, dots[len(dots)-1] = true, 0
			}
		}
	}
	return b.structure(count, line)
}

// tomlStringEnd returns the offset just after the string that starts at i.
func tomlStringEnd(data []byte, i int) int {
	q := data[i]
	if i+2 < len(data) && data[i+1] == q && data[i+2] == q {
		for j := i + 3; j+2 < len(data); j++ {
			if q == '"' && data[j] == '\\' {
				j++
				continue
			}
			if data[j] == q && data[j+1] == q && data[j+2] == q {
				for j+3 < len(data) && data[j+3] == q {
					j++
				}
				return j + 3
			}
		}
		return len(data)
	}
	for j := i + 1; j < len(data); j++ {
		switch {
		case q == '"' && data[j] == '\\':
			j++
		case data[j] == q || data[j] == '\n':
			return j + 1
		}
	}
	return len(data)
}

func countNewlines(p []byte) int {
	n := 0
	for _, c := range p {
		if c == '\n' {
			n++
		}
	}
	return n
}

func tomlValue(v any, b *budget) *Node {
	if b.fail != nil {
		return nil
	}
	switch t := v.(type) {
	case map[string]any:
		if !b.enter(0) || !b.node(0) {
			return nil
		}
		defer b.leave()
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := &Node{Kind: Map}
		for _, k := range keys {
			val := tomlValue(t[k], b)
			if val == nil {
				return nil
			}
			key, _ := b.str(k, 0, 0)
			out.Entries = append(out.Entries, Entry{Key: key, Value: val})
		}
		return out
	case []any:
		if !b.enter(0) || !b.node(0) {
			return nil
		}
		defer b.leave()
		out := &Node{Kind: List}
		for _, it := range t {
			val := tomlValue(it, b)
			if val == nil {
				return nil
			}
			out.Items = append(out.Items, val)
		}
		return out
	case string:
		return b.scalar(String, t, 0, 0)
	case bool:
		return b.scalar(Bool, strconv.FormatBool(t), 0, 0)
	case int64:
		return b.scalar(Number, strconv.FormatInt(t, 10), 0, 0)
	case float64:
		switch {
		case math.IsInf(t, 1):
			return b.scalar(Number, "Infinity", 0, 0)
		case math.IsInf(t, -1):
			return b.scalar(Number, "-Infinity", 0, 0)
		case math.IsNaN(t):
			return b.scalar(Number, "NaN", 0, 0)
		}
		return b.scalar(Number, strconv.FormatFloat(t, 'g', -1, 64), 0, 0)
	case time.Time:
		return b.scalar(String, t.Format(time.RFC3339Nano), 0, 0)
	case toml.LocalDate, toml.LocalTime, toml.LocalDateTime:
		return b.scalar(String, fmt.Sprint(t), 0, 0)
	}
	b.stop(RefuseInternal, 0, "an unexpected TOML value")
	return nil
}
