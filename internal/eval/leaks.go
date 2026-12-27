package eval

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This many bytes of a secret, plain or encoded, count as a leak of it.
const (
	plainRun  = 16
	base64Run = 22
)

// Excuse lets a bundle, and no other output, hold a known gap as a whole quoted value.
func Excuse(outputs map[string][]byte, gaps []string) (rest map[string][]byte, leaks []string) {
	rest, outside := map[string][]byte{}, map[string][]byte{}
	for name, data := range outputs {
		if strings.HasSuffix(name, ".muster.tgz") {
			for _, g := range gaps {
				data = bytes.ReplaceAll(data, []byte(`"`+g+`"`), []byte(`""`))
			}
		} else {
			outside[name] = data
		}
		rest[name] = data
	}
	return rest, Leaks(outside, gaps)
}

// Leaks says which outputs hold a secret, without quoting it.
func Leaks(outputs map[string][]byte, secrets []string) []string {
	plain, encoded, hexed := map[string]int{}, map[string]int{}, map[string]int{}
	short := map[string]int{}
	runs := func(into map[string]int, s string, n, secret int) {
		for i := 0; i+n <= len(s); i++ {
			into[s[i:i+n]] = secret
		}
	}
	for i, s := range secrets {
		if len(s) < plainRun {
			if s != "" {
				short[s] = i
			}
			continue
		}
		runs(plain, s, plainRun, i)
		runs(hexed, hex.EncodeToString([]byte(s)), 2*plainRun, i)
		for pad := range 3 {
			padded := append(make([]byte, pad), s...)
			for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
				e := enc.EncodeToString(padded)[(pad*4+2)/3:]
				if len(padded)%3 != 0 {
					e = e[:len(e)-1] // also depends on the byte after the secret
				}
				runs(encoded, e, base64Run, i)
			}
		}
	}

	var out []string
	for _, name := range slices.Sorted(maps.Keys(outputs)) {
		data := outputs[name]
		found := map[int]string{}
		scan := func(data []byte, in map[string]int, n int, how string) {
			for i := 0; i+n <= len(data); i++ {
				if s, ok := in[string(data[i:i+n])]; ok && found[s] == "" {
					found[s] = how
				}
			}
		}
		scan(data, plain, plainRun, "plain")
		scan(data, encoded, base64Run, "base64")
		scan(bytes.ToLower(data), hexed, 2*plainRun, "hex")
		scan(unpercent(data), plain, plainRun, "percent-encoded")
		for s, i := range short {
			if bytes.Contains(data, []byte(s)) {
				found[i] = "plain"
			}
		}
		for _, i := range slices.Sorted(maps.Keys(found)) {
			out = append(out, fmt.Sprintf("%s: secret %d of %d, %s", name, i+1, len(secrets), found[i]))
		}
	}
	return out
}

func unpercent(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		if data[i] == '%' && i+2 < len(data) {
			if b, err := hex.DecodeString(string(data[i+1 : i+3])); err == nil {
				out = append(out, b[0])
				i += 2
				continue
			}
		}
		out = append(out, data[i])
	}
	return out
}

// Active says what in an output could act in the program that opens it.
func Active(name string, data []byte, hostile []string) []string {
	var out []string
	bad := func(format string, args ...any) {
		out = append(out, name+": "+fmt.Sprintf(format, args...))
	}
	if !utf8.Valid(data) {
		bad("not UTF-8")
	}
	for i, r := range string(data) {
		if unsafeRune(r) {
			bad("character %U at byte %d", r, i)
			break
		}
	}
	switch ext := strings.ToLower(path.Ext(name)); ext {
	case ".html", ".md":
		if ext == ".md" {
			text, open := outsideCode(string(data))
			if open {
				bad("a code fence is never closed")
			}
			data = []byte(text)
		}
		for _, h := range hostile {
			markup := strings.Contains(h, "<") ||
				ext == ".md" && (strings.Contains(h, "](") || strings.Contains(h, "\n"))
			if markup && bytes.Contains(data, []byte(h)) {
				bad("markup left as it was: %q", h)
			}
		}
	case ".csv":
		rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
		if err != nil {
			bad("does not parse: %v", err)
		}
		for i, row := range rows {
			for j, cell := range row {
				if formula(cell) {
					bad("row %d column %d reads as a formula", i+1, j+1)
				}
			}
		}
	}
	return out
}

// outsideCode drops fenced blocks and code spans; a span ends on its own line.
func outsideCode(md string) (string, bool) {
	var out strings.Builder
	fence := ""
	for line := range strings.Lines(md) {
		t := strings.TrimRight(strings.TrimLeft(line, " "), " \r\n")
		run := t[:len(t)-len(strings.TrimLeft(t, "`"))]
		switch {
		case fence != "":
			if len(run) >= len(fence) && run == t {
				fence = ""
			}
		case len(run) >= 3 && !strings.Contains(t[len(run):], "`"):
			fence = run
		default:
			dropSpans(&out, line)
		}
	}
	return out.String(), fence != ""
}

func dropSpans(out *strings.Builder, line string) {
	ticks := func(i int) int { return len(line[i:]) - len(strings.TrimLeft(line[i:], "`")) }
	for i := 0; i < len(line); {
		n := ticks(i)
		switch {
		case line[i] == '\\' && i+1 < len(line):
			out.WriteString(line[i : i+2])
			i += 2
			continue
		case n == 0:
			out.WriteByte(line[i])
			i++
			continue
		}
		end := -1
		for j := i + n; j < len(line); j++ {
			if m := ticks(j); m > 0 {
				if m == n {
					end = j + m
					break
				}
				j += m - 1
			}
		}
		if end < 0 {
			out.WriteString(line[i : i+n])
			i += n
			continue
		}
		out.WriteByte(' ')
		i = end
	}
}

// Tag characters show as nothing, and direction changes reorder what is shown.
func unsafeRune(r rune) bool {
	switch {
	case r == '\n' || r == '\t' || r == '\r':
		return false
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r >= 0xE0000 && r <= 0xE007F:
		return true
	}
	return unicode.IsControl(r)
}

func formula(cell string) bool {
	if cell == "" || !strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
		return false
	}
	_, err := strconv.ParseFloat(cell, 64)
	return err != nil
}
