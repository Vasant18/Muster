// Package scrub runs both redaction passes over one file: the textual pass
// on the bytes, then the structural pass over every string the parser finds
// in the redacted text. The collector uses File; import uses Structural on
// files that were already through a textual pass.
package scrub

import (
	"bytes"
	"strconv"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/redact"
)

// Reasons a file is not kept. Each becomes a skipped entry, never content.
const (
	DropNotText    = "not-text"
	DropUnstable   = "redaction-unstable"
	DropUnresolved = "secret-not-located"
)

// RuleSecretInBundle is the rule raised when import finds a secret.
const RuleSecretInBundle = "MS-903"

// Outcome is what the passes made of one file. When Drop is set, Text is nil
// and the file must not be kept.
type Outcome struct {
	Text       []byte
	Textual    int
	Structural int
	Drop       string
	// Parsed is false when the structural pass could not parse the text;
	// the textual pass alone then stands, as for a "text" file.
	Parsed bool
}

// Format maps an allowlist format name to a parser format; ok is false for
// "text" and anything unknown.
func Format(name string) (parse.Format, bool) {
	switch name {
	case "json", "json5":
		return parse.JSON5, true // JSON5 reads JSON and JSONC too
	case "toml":
		return parse.TOML, true
	case "yaml":
		return parse.YAML, true
	case "env":
		return parse.Env, true
	case "front-matter":
		return parse.FrontMatter, true
	}
	return "", false
}

// File runs the textual pass and then, when format names a parser, the
// structural pass.
func File(e *redact.Engine, data []byte, format string, k redact.Key, lim parse.Limits) Outcome {
	t := e.Textual(data, k)
	switch t.Skipped {
	case "":
	case redact.SkipNotText:
		return Outcome{Drop: DropNotText}
	default:
		return Outcome{Drop: DropUnstable}
	}
	out := Outcome{Text: t.Text, Textual: t.Redactions}
	s := Structural(e, t.Text, format, k, lim)
	if s.Drop != "" {
		return Outcome{Drop: s.Drop}
	}
	out.Text, out.Structural, out.Parsed = s.Text, s.Structural, s.Parsed
	return out
}

// Structural parses text and replaces every secret string the engine
// recognises. A secret it cannot find as written drops the file.
func Structural(e *redact.Engine, text []byte, format string, k redact.Key, lim parse.Limits) Outcome {
	f, ok := Format(format)
	if !ok {
		return Outcome{Text: text}
	}
	res := parse.Parse(f, text, lim)
	if res.Tree == nil {
		return Outcome{Text: text}
	}
	r := e.Structural(text, Values(res.Tree, text), k)
	if r.Unresolved > 0 {
		return Outcome{Drop: DropUnresolved}
	}
	return Outcome{Text: r.Text, Structural: r.Redactions, Parsed: true}
}

// Values lists every string in the tree, values and map keys alike, with the
// nearest key above a value and its text as written in src when a position
// lets it be found.
func Values(t *parse.Tree, src []byte) []redact.StringValue {
	src = bytes.TrimPrefix(src, []byte("\xef\xbb\xbf"))
	lines := lineStarts(src)
	single := t.Format == parse.YAML
	var out []redact.StringValue
	var walk func(n *parse.Node, key string)
	walk = func(n *parse.Node, key string) {
		if n == nil {
			return
		}
		switch n.Kind {
		case parse.String:
			out = append(out, redact.StringValue{Key: key, Value: n.Value, Raw: rawAt(src, lines, n.Line, n.Col, single)})
		case parse.List:
			for _, it := range n.Items {
				walk(it, "")
			}
		case parse.Map:
			for _, en := range n.Entries {
				out = append(out, redact.StringValue{Value: en.Key})
				walk(en.Value, en.Key)
			}
		}
	}
	walk(t.Root, "")
	return out
}

func lineStarts(src []byte) []int {
	starts := []int{0}
	for i, c := range src {
		if c == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// rawAt returns the quoted string token that starts at line and col (1-based,
// byte column), or "" when there is none; the structural pass then looks for
// the decoded value. In YAML a single-quoted string escapes a quote by
// doubling it and knows no backslash escapes.
func rawAt(src []byte, lines []int, line, col int, yaml bool) string {
	if line < 1 || line > len(lines) || col < 1 {
		return ""
	}
	o := lines[line-1] + col - 1
	if o >= len(src) || (src[o] != '"' && src[o] != '\'') {
		return ""
	}
	q := src[o]
	for i := o + 1; i < len(src); i++ {
		switch c := src[i]; {
		case c == '\\' && !(yaml && q == '\''):
			i++
		case c == q && yaml && q == '\'' && i+1 < len(src) && src[i+1] == '\'':
			i++
		case c == q:
			return string(src[o : i+1])
		}
	}
	return ""
}

// FirstChangedLine is the 1-based line where after first differs from
// before, or 0 when they are equal. It points a finding at a line without
// carrying the value.
func FirstChangedLine(before, after []byte) int {
	line := 1
	for i := 0; i < len(before) && i < len(after); i++ {
		if before[i] != after[i] {
			return line
		}
		if before[i] == '\n' {
			line++
		}
	}
	if len(before) == len(after) {
		return 0
	}
	return line
}

// SecretNote is the note import raises for a file in which the structural
// pass found and replaced secrets.
// A count of 0 means the file's content was dropped from the stored copy
// because a secret in it could not be located.
func SecretNote(path string, line, count int) model.Note {
	if count == 0 {
		return model.Note{Rule: RuleSecretInBundle, Reason: "secret-dropped-at-import", Path: model.T(path),
			Message: model.T("content removed from the stored copy: a secret in it could not be located")}
	}
	return model.Note{Rule: RuleSecretInBundle, Reason: "secret-redacted-at-import", Path: model.T(path), Line: line,
		Message: model.T(strconv.Itoa(count) + " value(s) replaced in the stored copy")}
}
