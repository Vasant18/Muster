package repo

import (
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

type secretRef struct {
	name string
	ref
}

// secretsOf lists the secrets a job's text names: the job itself and the
// workflow around it (env, defaults), never another job.
func secretsOf(j *job) []secretRef {
	var out []secretRef
	look := func(n *parse.Node, base string) {
		n.Walk(func(p string, x *parse.Node) bool {
			if x.Kind == parse.String {
				for _, name := range secretNames(x.Value) {
					out = append(out, secretRef{name, ref{x.Line, base + p}})
				}
			}
			return true
		})
	}
	for _, e := range j.wf.root.Entries {
		if !strings.EqualFold(strings.TrimSpace(e.Key), "jobs") {
			look(e.Value, ptrJoin("", e.Key))
		}
	}
	look(j.node, j.ptr)
	return out
}

// secretNames reads the secrets an expression's text names, without
// evaluating it: secrets.NAME, secrets['NAME'], and "*" for the whole
// secrets context (toJSON(secrets)) or an index only known at run time.
// GITHUB_TOKEN is left out.
func secretNames(text string) []string {
	var out []string
	low := strings.ToLower(text)
	for i := 0; ; {
		k := strings.Index(low[i:], "secrets")
		if k < 0 {
			return out
		}
		start, end := i+k, i+k+len("secrets")
		i = end
		if start > 0 && (identByte(low[start-1]) || low[start-1] == '.') || end < len(low) && identByte(low[end]) {
			continue
		}
		j := skipSpace(text, end)
		name := ""
		switch {
		case j < len(text) && text[j] == '.':
			j = skipSpace(text, j+1)
			e := j
			for e < len(text) && identByte(text[e]) {
				e++
			}
			name = text[j:e]
		case j < len(text) && text[j] == '[':
			j = skipSpace(text, j+1)
			name = "*"
			if j < len(text) && (text[j] == '\'' || text[j] == '"') {
				if e := strings.IndexByte(text[j+1:], text[j]); e >= 0 && isIdent(text[j+1:j+1+e]) {
					name = text[j+1 : j+1+e]
				}
			}
		default:
			b := strings.TrimRight(text[:start], " \t\r\n")
			if strings.HasSuffix(b, "(") || strings.HasSuffix(b, ",") || strings.HasSuffix(b, "${{") {
				name = "*"
			}
		}
		if name != "" && !strings.EqualFold(name, "GITHUB_TOKEN") {
			out = append(out, name)
		}
	}
}

func identByte(b byte) bool {
	return b == '_' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func skipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

var authorChecks = []string{"author_association", "github.actor", "github.triggering_actor", "sender.login", "user.login"}

// checksAuthor reports whether an if: condition limits the job to some
// authors. It is read, not evaluated: a condition with "||" or "!" may let
// anyone through, so it is not counted as a guard.
func checksAuthor(cond string) bool {
	l := strings.ToLower(cond)
	if strings.Contains(l, "||") || strings.Contains(l, "!") {
		return false
	}
	for _, w := range authorChecks {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}
