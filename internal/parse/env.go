package parse

import (
	"strings"
)

// readEnv reads KEY=VALUE lines into a map of strings. It takes an optional
// "export " prefix, double quotes with \n \t \r \" \\ escapes (which may span
// lines), single quotes taken literally, and an unquoted value up to " #".
// It does not expand ${VAR}. A line it cannot read is noted and skipped.
func readEnv(data []byte, b *budget) (*Node, []Note) {
	if !b.enter(1) || !b.node(1) {
		return nil, nil
	}
	defer b.leave()
	src := strings.ReplaceAll(string(data), "\r\n", "\n")
	out := &Node{Kind: Map, Line: 1, Col: 1}
	var notes []Note
	line := 1
	for pos := 0; pos < len(src); {
		if !b.tick(line) {
			return nil, nil
		}
		end := strings.IndexByte(src[pos:], '\n')
		if end < 0 {
			end = len(src)
		} else {
			end += pos
		}
		raw := src[pos:end]
		next, nextLine := end+1, line+1
		s := strings.TrimLeft(raw, " \t")
		col := len(raw) - len(s) + 1
		if t, ok := strings.CutPrefix(s, "export "); ok {
			t = strings.TrimLeft(t, " \t")
			col += len(s) - len(t)
			s = t
		}
		eq := strings.IndexByte(s, '=')
		switch {
		case s == "" || s[0] == '#':
		case eq <= 0 || !envKey(strings.TrimRight(s[:eq], " \t")):
			notes = append(notes, Note{Reason: NoteBadLine, Line: line, Col: col})
		default:
			key := strings.TrimRight(s[:eq], " \t")
			v := strings.TrimLeft(s[eq+1:], " \t")
			vstart := end - len(v) // offset of the value in src
			var val string
			ok := true
			switch {
			case strings.HasPrefix(v, `"`):
				var stop int
				val, stop, ok = envDouble(src, vstart+1)
				if ok {
					nextLine = line + strings.Count(src[pos:stop], "\n") + 1
					if i := strings.IndexByte(src[stop:], '\n'); i >= 0 {
						next = stop + i + 1
					} else {
						next = len(src)
					}
				}
			case strings.HasPrefix(v, "'"):
				var e int
				if e = strings.IndexByte(v[1:], '\''); e < 0 {
					ok = false
				} else {
					val = v[1 : 1+e]
				}
			default:
				if i := strings.Index(v, " #"); i >= 0 {
					v = v[:i]
				}
				if i := strings.Index(v, "\t#"); i >= 0 {
					v = v[:i]
				}
				val = strings.TrimRight(v, " \t")
			}
			if !ok {
				notes = append(notes, Note{Reason: NoteBadLine, Line: line, Col: col})
				break
			}
			n := b.scalar(String, val, line, col+eq+1)
			if n == nil {
				return nil, nil
			}
			k, _ := b.str(key, line, col)
			out.Entries = append(out.Entries, Entry{Key: k, Line: line, Col: col, Value: n})
		}
		pos, line = next, nextLine
	}
	return out, notes
}

// envDouble reads a double-quoted value starting just after the quote. It
// returns the value, the offset after the closing quote, and false when the
// quote is not closed.
func envDouble(src string, i int) (string, int, bool) {
	var sb strings.Builder
	for ; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\\' && i+1 < len(src):
			i++
			switch src[i] {
			case 'n':
				sb.WriteByte('\n')
			case 't':
				sb.WriteByte('\t')
			case 'r':
				sb.WriteByte('\r')
			case '"', '\\', '$', '`':
				sb.WriteByte(src[i])
			default:
				sb.WriteByte('\\')
				sb.WriteByte(src[i])
			}
		case c == '"':
			return sb.String(), i + 1, true
		default:
			sb.WriteByte(c)
		}
	}
	return "", len(src), false
}

func envKey(k string) bool {
	if k == "" {
		return false
	}
	for i, c := range k {
		switch {
		case c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
		case i > 0 && (c >= '0' && c <= '9' || c == '.' || c == '-'):
		default:
			return false
		}
	}
	return true
}
