package redact

import (
	"bytes"
	"slices"
)

var (
	pemBegin   = []byte("-----BEGIN ")
	pemPrivate = []byte("PRIVATE KEY-----")
	pemEnd     = []byte("-----END ")
	pemDashes  = []byte("-----")
)

// pem replaces private key blocks. A block opens at "-----BEGIN " when
// "PRIVATE KEY-----" follows on the same line. A block that ends on its own
// line becomes one placeholder there. Otherwise the opening line keeps what
// comes before the marker, every line up to and including the END line
// becomes the placeholder, and the END line keeps what follows its closing
// dashes. A block with no END line runs to the end of the file. The secret
// behind a multi-line placeholder is the line after the opening line, so two
// different keys get different fingerprints.
func pem(t []byte, k Key) ([]byte, int) {
	if !bytes.Contains(t, pemBegin) {
		return t, 0
	}
	lines := bytes.Split(t, []byte("\n"))
	out := make([][]byte, 0, len(lines))
	var ph []byte
	inBlock := false
	n := 0
	for i, line := range lines {
		cur, cr := trimCR(line)
		var acc []byte
		if inBlock {
			j := bytes.Index(cur, pemEnd)
			if j < 0 {
				out = append(out, slices.Concat(ph, cr))
				continue
			}
			after := cur[j+len(pemEnd):]
			cur = nil
			if q := bytes.Index(after, pemDashes); q >= 0 {
				cur = after[q+len(pemDashes):]
			}
			acc = slices.Clone(ph)
			inBlock = false
		}
		for {
			s := pemOpening(cur)
			if s < 0 {
				acc = append(acc, cur...)
				break
			}
			rest := cur[s:]
			if a := bytes.Index(rest, pemEnd); a >= 0 {
				b := rest[a+len(pemEnd):]
				if c := bytes.Index(b, pemDashes); c >= 0 {
					span := rest[:a+len(pemEnd)+c+len(pemDashes)]
					acc = slices.Concat(acc, cur[:s], k.Placeholder(span))
					n++
					cur = b[c+len(pemDashes):]
					continue
				}
			}
			part := rest
			if i+1 < len(lines) {
				part, _ = trimCR(lines[i+1])
			}
			ph = k.Placeholder(part)
			n++
			acc = slices.Concat(acc, cur[:s], ph)
			inBlock = true
			break
		}
		out = append(out, slices.Concat(acc, cr))
	}
	return bytes.Join(out, []byte("\n")), n
}

// pemOpening is the index of the first "-----BEGIN " when a private key
// marker follows it on the line, or -1.
func pemOpening(line []byte) int {
	s := bytes.Index(line, pemBegin)
	if s < 0 || !bytes.Contains(line[s+len(pemBegin):], pemPrivate) {
		return -1
	}
	return s
}

func trimCR(line []byte) (content, cr []byte) {
	if n := len(line); n > 0 && line[n-1] == '\r' {
		return line[:n-1], line[n-1:]
	}
	return line, nil
}
