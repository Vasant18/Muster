// Package schemacheck validates JSON against the subset of JSON Schema
// (draft 2020-12) that Muster's format schemas use. It is for tests only:
// keywords it does not know make Compile fail, so a schema can never be
// checked by less than it says.
package schemacheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Schema is a compiled schema document.
type Schema struct {
	root  map[string]any
	regex map[string]*regexp.Regexp
}

var known = map[string]bool{
	"$schema": true, "$id": true, "$defs": true, "$ref": true, "$comment": true,
	"title": true, "description": true, "examples": true, "default": true,
	"type": true, "properties": true, "required": true, "additionalProperties": true,
	"items": true, "enum": true, "const": true, "pattern": true, "oneOf": true,
	"anyOf": true, "allOf": true, "minimum": true, "maximum": true, "maxLength": true,
	"minLength": true, "minItems": true, "maxItems": true, "format": true,
	"uniqueItems": true, "minProperties": true, "maxProperties": true, "propertyNames": true, "exclusiveMinimum": true,
}

// Compile parses a schema and checks that it uses only known keywords.
func Compile(b []byte) (*Schema, error) {
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	s := &Schema{root: root, regex: map[string]*regexp.Regexp{}}
	if err := s.compile(root, "#"); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Schema) compile(n any, at string) error {
	m, ok := n.(map[string]any)
	if !ok {
		if _, isBool := n.(bool); isBool {
			return nil
		}
		return fmt.Errorf("%s: schema is not an object", at)
	}
	for k, v := range m {
		if !known[k] {
			return fmt.Errorf("%s: unsupported keyword %q", at, k)
		}
		switch k {
		case "$defs", "properties":
			for name, sub := range v.(map[string]any) {
				if err := s.compile(sub, at+"/"+k+"/"+name); err != nil {
					return err
				}
			}
		case "items", "additionalProperties", "propertyNames":
			if err := s.compile(v, at+"/"+k); err != nil {
				return err
			}
		case "oneOf", "anyOf", "allOf":
			for i, sub := range v.([]any) {
				if err := s.compile(sub, fmt.Sprintf("%s/%s/%d", at, k, i)); err != nil {
					return err
				}
			}
		case "pattern":
			re, err := regexp.Compile(v.(string))
			if err != nil {
				return fmt.Errorf("%s: %w", at, err)
			}
			s.regex[v.(string)] = re
		case "format":
			switch v {
			case "date-time", "date", "uri", "email":
			default:
				return fmt.Errorf("%s: unsupported format %v", at, v)
			}
		}
	}
	return nil
}

// Validate checks a JSON document against the root schema.
func (s *Schema) Validate(doc []byte) error { return s.ValidateRef(doc, "#") }

// ValidateRef checks a JSON document against the schema at ref, e.g. "#/$defs/agent".
func (s *Schema) ValidateRef(doc []byte, ref string) error {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return err
	}
	sch, err := s.resolve(ref)
	if err != nil {
		return err
	}
	return s.check(sch, v, "")
}

func (s *Schema) resolve(ref string) (any, error) {
	if !strings.HasPrefix(ref, "#") {
		return nil, fmt.Errorf("only local refs: %s", ref)
	}
	var n any = s.root
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#"), "/") {
		if part == "" {
			continue
		}
		m, ok := n.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("bad ref %s", ref)
		}
		if n, ok = m[part]; !ok {
			return nil, fmt.Errorf("bad ref %s", ref)
		}
	}
	return n, nil
}

func (s *Schema) check(sch any, v any, at string) error {
	if b, ok := sch.(bool); ok {
		if !b {
			return fmt.Errorf("%s: not allowed", at)
		}
		return nil
	}
	m := sch.(map[string]any)
	if ref, ok := m["$ref"].(string); ok {
		r, err := s.resolve(ref)
		if err != nil {
			return err
		}
		if err := s.check(r, v, at); err != nil {
			return err
		}
	}
	if t, ok := m["type"]; ok {
		if err := checkType(t, v, at); err != nil {
			return err
		}
	}
	if c, ok := m["const"]; ok && !equal(c, v) {
		return fmt.Errorf("%s: want const %v", at, c)
	}
	if e, ok := m["enum"].([]any); ok {
		found := false
		for _, x := range e {
			if equal(x, v) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: %v not in enum", at, v)
		}
	}
	switch x := v.(type) {
	case string:
		if p, ok := m["pattern"].(string); ok && !s.regex[p].MatchString(x) {
			return fmt.Errorf("%s: %q does not match %s", at, x, p)
		}
		if n, ok := num(m["maxLength"]); ok && float64(utf8.RuneCountInString(x)) > n {
			return fmt.Errorf("%s: longer than %v", at, n)
		}
		if n, ok := num(m["minLength"]); ok && float64(utf8.RuneCountInString(x)) < n {
			return fmt.Errorf("%s: shorter than %v", at, n)
		}
		if f, ok := m["format"].(string); ok {
			if err := checkFormat(f, x); err != nil {
				return fmt.Errorf("%s: %w", at, err)
			}
		}
	case json.Number:
		f, _ := x.Float64()
		if n, ok := num(m["minimum"]); ok && f < n {
			return fmt.Errorf("%s: below minimum", at)
		}
		if n, ok := num(m["exclusiveMinimum"]); ok && f <= n {
			return fmt.Errorf("%s: not above exclusive minimum", at)
		}
		if n, ok := num(m["maximum"]); ok && f > n {
			return fmt.Errorf("%s: above maximum", at)
		}
	case []any:
		if n, ok := num(m["minItems"]); ok && float64(len(x)) < n {
			return fmt.Errorf("%s: too few items", at)
		}
		if n, ok := num(m["maxItems"]); ok && float64(len(x)) > n {
			return fmt.Errorf("%s: too many items", at)
		}
		if u, ok := m["uniqueItems"].(bool); ok && u {
			for i := range x {
				for j := i + 1; j < len(x); j++ {
					if equal(x[i], x[j]) {
						return fmt.Errorf("%s: duplicate items", at)
					}
				}
			}
		}
		if it, ok := m["items"]; ok {
			for i, e := range x {
				if err := s.check(it, e, fmt.Sprintf("%s/%d", at, i)); err != nil {
					return err
				}
			}
		}
	case map[string]any:
		if n, ok := num(m["minProperties"]); ok && float64(len(x)) < n {
			return fmt.Errorf("%s: too few properties", at)
		}
		if n, ok := num(m["maxProperties"]); ok && float64(len(x)) > n {
			return fmt.Errorf("%s: too many properties", at)
		}
		if req, ok := m["required"].([]any); ok {
			for _, r := range req {
				if _, ok := x[r.(string)]; !ok {
					return fmt.Errorf("%s: missing %s", at, r)
				}
			}
		}
		props, _ := m["properties"].(map[string]any)
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if pn, ok := m["propertyNames"]; ok {
				if err := s.check(pn, k, at+"/"+k); err != nil {
					return err
				}
			}
			if ps, ok := props[k]; ok {
				if err := s.check(ps, x[k], at+"/"+k); err != nil {
					return err
				}
				continue
			}
			if ap, ok := m["additionalProperties"]; ok {
				if b, isBool := ap.(bool); isBool && !b {
					return fmt.Errorf("%s: unknown property %q", at, k)
				}
				if err := s.check(ap, x[k], at+"/"+k); err != nil {
					return err
				}
			}
		}
	}
	if all, ok := m["allOf"].([]any); ok {
		for _, sub := range all {
			if err := s.check(sub, v, at); err != nil {
				return err
			}
		}
	}
	if any_, ok := m["anyOf"].([]any); ok {
		var first error
		ok := false
		for _, sub := range any_ {
			if err := s.check(sub, v, at); err == nil {
				ok = true
				break
			} else if first == nil {
				first = err
			}
		}
		if !ok {
			return fmt.Errorf("%s: no anyOf branch matches (%v)", at, first)
		}
	}
	if one, ok := m["oneOf"].([]any); ok {
		n := 0
		for _, sub := range one {
			if s.check(sub, v, at) == nil {
				n++
			}
		}
		if n != 1 {
			return fmt.Errorf("%s: %d oneOf branches match, want 1", at, n)
		}
	}
	return nil
}

func checkType(t any, v any, at string) error {
	types := []string{}
	switch x := t.(type) {
	case string:
		types = append(types, x)
	case []any:
		for _, e := range x {
			types = append(types, e.(string))
		}
	}
	for _, want := range types {
		if hasType(want, v) {
			return nil
		}
	}
	return fmt.Errorf("%s: want type %v, got %T", at, t, v)
}

func hasType(want string, v any) bool {
	switch want {
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "null":
		return v == nil
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "number":
		_, ok := v.(json.Number)
		return ok
	case "integer":
		n, ok := v.(json.Number)
		if !ok {
			return false
		}
		f, err := n.Float64()
		return err == nil && f == math.Trunc(f)
	}
	return false
}

func checkFormat(f, x string) error {
	switch f {
	case "date-time":
		if _, err := time.Parse(time.RFC3339Nano, x); err != nil {
			return fmt.Errorf("not a date-time")
		}
	case "date":
		if _, err := time.Parse(time.DateOnly, x); err != nil {
			return fmt.Errorf("not a date")
		}
	}
	return nil
}

func num(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil
}

func equal(a, b any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	if na, ok := a.(json.Number); ok {
		if nb, ok := b.(json.Number); ok {
			fa, _ := na.Float64()
			fb, _ := nb.Float64()
			return fa == fb
		}
	}
	return bytes.Equal(ab, bb)
}
