// Package model holds Muster's records: what a census knows about agents,
// servers, skills, hooks, credentials and the evidence behind them. It does no
// I/O. Every string that came from a customer's file is a Text, which cannot be
// printed by accident: only package safeout turns it into output.
package model

import (
	"encoding/json"
	"fmt"
	"strconv"
)

// Text is a string from evidence. It is hostile: it may hold terminal escapes,
// HTML, Markdown, CSV formulas or instructions aimed at a model. It has no
// String method, and fmt prints a placeholder instead of its content, so an
// error message or a log line cannot carry it raw.
type Text struct{ s string }

// T wraps s as evidence text.
func T(s string) Text { return Text{s: s} }

// Texts wraps each string.
func Texts(ss ...string) []Text {
	if len(ss) == 0 {
		return nil
	}
	out := make([]Text, len(ss))
	for i, s := range ss {
		out[i] = Text{s: s}
	}
	return out
}

// Raw returns the content. Use it for comparisons and catalogue lookups only.
// Renderers must go through safeout; an architecture test forbids Raw in the
// report and export packages.
func (t Text) Raw() string { return t.s }

// IsZero reports whether the text is empty.
func (t Text) IsZero() bool { return t.s == "" }

// Len is the length in bytes.
func (t Text) Len() int { return len(t.s) }

// Prefixed is the text behind a label of Muster's own; the result is still evidence.
func (t Text) Prefixed(label string) Text { return Text{s: label + t.s} }

// Equal compares two texts byte for byte.
func (t Text) Equal(u Text) bool { return t.s == u.s }

// Format makes every fmt verb print a placeholder, never the content.
func (t Text) Format(f fmt.State, verb rune) {
	f.Write([]byte("model.Text(len=" + strconv.Itoa(len(t.s)) + ")"))
}

// MarshalJSON writes the text as a JSON string. JSON is a data format: the
// reader decides how to show it.
func (t Text) MarshalJSON() ([]byte, error) { return json.Marshal(t.s) }

// UnmarshalJSON reads a JSON string.
func (t *Text) UnmarshalJSON(b []byte) error { return json.Unmarshal(b, &t.s) }
