// Package scrub runs both redaction passes over one file: the textual pass
// on the bytes, then the structural pass over every string the parser finds
// in the redacted text. The collector uses File; import uses Structural on
// files that were already through a textual pass.
package scrub

import (
	"bytes"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/redact"
)

// Reasons a file is not kept. Each becomes a skipped entry, never content.
const (
	DropNotText    = "not-text"
	DropUnstable   = "redaction-unstable"
	DropUnresolved = "secret-not-located"
	// Only the plist reader can see a name in a plist, so one it cannot read
	// is not kept.
	DropUnparsed = "unreadable-plist"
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
	values, ok := stringsOf(text, format, lim)
	if !ok {
		if format == "plist" {
			return Outcome{Drop: DropUnparsed}
		}
		return Outcome{Text: text}
	}
	r := e.Structural(text, values, k)
	if r.Unresolved > 0 {
		return Outcome{Drop: DropUnresolved}
	}
	return Outcome{Text: r.Text, Structural: r.Redactions, Parsed: true}
}

// stringsOf parses text as format names it; ok is false when nothing reads it.
func stringsOf(text []byte, format string, lim parse.Limits) ([]redact.StringValue, bool) {
	switch format {
	case "process-list":
		return processValues(text), true
	case "systemd":
		return unitValues(text), true
	case "plist":
		root, err := parse.PropertyList(text)
		if err != nil {
			return nil, false
		}
		values := Values(&parse.Tree{Root: root}, text)
		for i, v := range values {
			if v.Raw == "" && strings.ContainsAny(v.Value, "&<>") {
				values[i].Raw = xmlText.Replace(v.Value)
			}
		}
		return values, true
	}
	f, ok := Format(format)
	if !ok {
		return nil, false
	}
	res := parse.Parse(f, text, lim)
	if res.Tree == nil {
		return nil, false
	}
	return Values(res.Tree, text), true
}

var xmlText = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// commandKeys name a command line or its arguments.
var commandKeys = map[string]bool{"args": true, "command": true, "cmd": true, "entrypoint": true,
	"Program": true, "ProgramArguments": true}

// flagValues pairs each "--name" word with the word after it, so the name can
// mark that word as a secret.
func flagValues(words []string) []redact.StringValue {
	var out []redact.StringValue
	for i := 1; i < len(words); i++ {
		flag, v := words[i-1], words[i]
		if strings.HasPrefix(flag, "-") && !strings.ContainsAny(flag, "= ") && !strings.HasPrefix(v, "-") {
			out = append(out, redact.StringValue{Key: strings.TrimLeft(flag, "-"), Value: v})
		}
	}
	return out
}

// commandValues pairs the flags of a command line, and of a command quoted
// inside it.
func commandValues(line string, depth int) []redact.StringValue {
	var out []redact.StringValue
	for _, words := range parse.ShellWords(line, true) {
		out = append(out, flagValues(words)...)
		for _, w := range words {
			if depth > 0 && strings.ContainsAny(w, " \t\n") {
				out = append(out, commandValues(w, depth-1)...)
			}
		}
	}
	return out
}

// processLimits bound the one line of a process list read as JSON.
var processLimits = parse.Limits{MaxBytes: 8 << 10, MaxDepth: 4, MaxNodes: 600, MaxString: 8 << 10}

// processValues lists the strings of a process list, line by line: a JSON
// record as the tree it is, whose command strings are read as command lines,
// and any other line as the words of a command, so that a flag names the word
// after it and a NAME=value word names its value. A JSON line that does not
// parse is read as words too.
func processValues(text []byte) []redact.StringValue {
	var out []redact.StringValue
	for _, line := range strings.Split(string(text), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line[0] == '{' {
			if res := parse.Parse(parse.JSON, []byte(line), processLimits); res.Tree != nil && res.Tree.Root != nil {
				out = append(out, Values(res.Tree, []byte(line))...)
				for _, e := range res.Tree.Root.Entries {
					if e.Value.Kind == parse.String && (e.Key == "cmdline" || e.Key == "command") {
						out = append(out, commandValues(e.Value.Value, 1)...)
					}
				}
				continue
			}
		}
		words := strings.Fields(line)
		for _, w := range words {
			if name, v, ok := strings.Cut(w, "="); ok && name != "" {
				out = append(out, redact.StringValue{Key: name, Value: v})
			} else {
				out = append(out, redact.StringValue{Value: w})
			}
		}
		out = append(out, flagValues(words)...)
		out = append(out, commandValues(line, 1)...)
	}
	return out
}

func unitValues(text []byte) []redact.StringValue {
	var out []redact.StringValue
	for _, d := range parse.UnitDirectives(string(text)) {
		switch {
		case d.Key == "Environment":
			for _, words := range parse.ShellWords(d.Value, false) {
				for _, w := range words {
					name, v, ok := strings.Cut(w, "=")
					if !ok {
						name, v = "", w
					}
					out = append(out, redact.StringValue{Key: name, Value: v})
				}
			}
		case d.Key == "SetCredential":
			if _, v, ok := strings.Cut(d.Value, ":"); ok {
				out = append(out, redact.StringValue{Key: "secret", Value: v})
			}
		default:
			out = append(out, redact.StringValue{Value: d.Value})
			if strings.HasPrefix(d.Key, "Exec") {
				out = append(out, commandValues(d.Value, 1)...)
			}
		}
	}
	return out
}

// Values lists every string in the tree, values and map keys alike, with the
// nearest key above a value, or the flag before an argument, and its text as
// written in src when a position lets it be found.
func Values(t *parse.Tree, src []byte) []redact.StringValue {
	src = bytes.TrimPrefix(src, []byte("\xef\xbb\xbf"))
	lines := lineStarts(src)
	single := t.Format == parse.YAML
	var out []redact.StringValue
	var walk func(n *parse.Node, key string, command bool)
	walk = func(n *parse.Node, key string, command bool) {
		if n == nil {
			return
		}
		switch n.Kind {
		case parse.String:
			out = append(out, redact.StringValue{Key: key, Value: n.Value, Raw: rawAt(src, lines, n.Line, n.Col, single)})
			if command && strings.ContainsAny(n.Value, " \t\n") {
				out = append(out, commandValues(n.Value, 1)...)
			}
		case parse.List:
			words := make([]string, len(n.Items))
			for i, it := range n.Items {
				if it.Kind == parse.String {
					words[i] = it.Value
				}
				walk(it, "", command)
			}
			out = append(out, flagValues(words)...)
		case parse.Map:
			for _, en := range n.Entries {
				out = append(out, redact.StringValue{Value: en.Key})
				walk(en.Value, en.Key, commandKeys[en.Key])
			}
		}
	}
	walk(t.Root, "", false)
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
