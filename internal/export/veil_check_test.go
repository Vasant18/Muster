package export_test

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
)

// This file is the structural check of the seed files: a hand-written reader
// for the small part of CEL the exporter writes, and for the two policy
// layouts. It is the stand-in for VEIL's own loader (veil_loader_test.go runs
// that one when VEIL is at hand), and it decides calls the way VEIL does, so a
// test can say what a policy means and not only that it parses.

type celNode interface {
	eval(vars map[string]string) bool
}

type (
	celOr  []celNode
	celAnd []celNode
	celEq  struct{ v, lit string }
	celFn  struct{ v, fn, lit string }
)

func (n celOr) eval(v map[string]string) bool {
	for _, x := range n {
		if x.eval(v) {
			return true
		}
	}
	return false
}

func (n celAnd) eval(v map[string]string) bool {
	for _, x := range n {
		if !x.eval(v) {
			return false
		}
	}
	return true
}

func (n celEq) eval(v map[string]string) bool { return v[n.v] == n.lit }

func (n celFn) eval(v map[string]string) bool {
	if n.fn == "startsWith" {
		return strings.HasPrefix(v[n.v], n.lit)
	}
	return strings.Contains(v[n.v], n.lit)
}

type celParser struct {
	s    string
	i    int
	vars []string // variables the rule may read
	err  error
}

func parseCEL(s string, vars ...string) (celNode, error) {
	p := &celParser{s: s, vars: vars}
	n := p.or()
	p.space()
	if p.err == nil && p.i != len(p.s) {
		p.fail("text after the expression")
	}
	return n, p.err
}

func (p *celParser) fail(format string, a ...any) {
	if p.err == nil {
		p.err = fmt.Errorf("at %d: "+format, append([]any{p.i}, a...)...)
	}
}

func (p *celParser) space() {
	for p.i < len(p.s) && p.s[p.i] == ' ' {
		p.i++
	}
}

func (p *celParser) take(tok string) bool {
	p.space()
	if strings.HasPrefix(p.s[p.i:], tok) {
		p.i += len(tok)
		return true
	}
	return false
}

func (p *celParser) or() celNode {
	n := celOr{p.and()}
	for p.err == nil && p.take("||") {
		n = append(n, p.and())
	}
	if len(n) == 1 {
		return n[0]
	}
	return n
}

func (p *celParser) and() celNode {
	n := celAnd{p.atom()}
	for p.err == nil && p.take("&&") {
		n = append(n, p.atom())
	}
	if len(n) == 1 {
		return n[0]
	}
	return n
}

var identRe = regexp.MustCompile(`^[A-Za-z]+(\.[A-Za-z]+)?`)

func (p *celParser) atom() celNode {
	if p.err != nil {
		return nil
	}
	if p.take("(") {
		n := p.or()
		if !p.take(")") {
			p.fail("missing )")
		}
		return n
	}
	p.space()
	name := identRe.FindString(p.s[p.i:])
	// a method name is not a variable: stop before ".startsWith"
	for _, m := range []string{".startsWith", ".contains"} {
		name = strings.TrimSuffix(name, m)
	}
	if !slices.Contains(p.vars, name) {
		p.fail("variable %q is not one of %v", name, p.vars)
		return nil
	}
	p.i += len(name)
	switch {
	case p.take("=="):
		return celEq{name, p.str()}
	case p.take(".startsWith("), p.take(".contains("):
		fn := "contains"
		if strings.HasSuffix(p.s[:p.i], ".startsWith(") {
			fn = "startsWith"
		}
		lit := p.str()
		if !p.take(")") {
			p.fail("missing )")
		}
		return celFn{name, fn, lit}
	}
	p.fail("%s is neither compared nor called", name)
	return nil
}

func (p *celParser) str() string {
	p.space()
	start := p.i
	if p.i >= len(p.s) || p.s[p.i] != '"' {
		p.fail("a string literal is expected")
		return ""
	}
	for p.i++; p.i < len(p.s); p.i++ {
		if p.s[p.i] == '\\' {
			p.i++
		} else if p.s[p.i] == '"' {
			p.i++
			v, ok := celUnquote(p.s[start:p.i])
			if !ok {
				p.fail("bad string literal %s", p.s[start:p.i])
			}
			return v
		}
	}
	p.fail("string literal never ends")
	return ""
}

// celUnquote reads a CEL double-quoted literal, accepting only what the
// exporter writes: printable ASCII, \" \\ and \u \U escapes.
func celUnquote(lit string) (string, bool) {
	if len(lit) < 2 || lit[0] != '"' || lit[len(lit)-1] != '"' {
		return "", false
	}
	body := lit[1 : len(lit)-1]
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c == '"' || c < 0x20 || c >= 0x7f:
			return "", false
		case c != '\\':
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(body) {
			return "", false
		}
		switch body[i] {
		case '"', '\\':
			b.WriteByte(body[i])
		case 'u', 'U':
			n := 4
			if body[i] == 'U' {
				n = 8
			}
			if i+n >= len(body) {
				return "", false
			}
			v, err := strconv.ParseUint(body[i+1:i+1+n], 16, 32)
			if err != nil || !utf8.ValidRune(rune(v)) {
				return "", false
			}
			b.WriteRune(rune(v))
			i += n
		default:
			return "", false
		}
	}
	return b.String(), true
}

type dpRule struct {
	Name   string `toml:"name"`
	When   string `toml:"when"`
	Action string `toml:"action"`
	cond   celNode
}

type dpFile struct {
	Mode string `toml:"mode"`
	MCP  struct {
		Default string   `toml:"default"`
		Rules   []dpRule `toml:"rules"`
	} `toml:"mcp"`
}

type azRole struct {
	Name  string   `toml:"name"`
	Allow []string `toml:"allow"`
	Ask   []string `toml:"ask"`
}

type azRule struct {
	Name   string `toml:"name"`
	When   string `toml:"when"`
	Effect string `toml:"effect"`
	cond   celNode
}

type azFile struct {
	Anonymous   string   `toml:"anonymous"`
	ApprovalTTL string   `toml:"approval_ttl"`
	Approvers   int      `toml:"approvers"`
	Roles       []azRole `toml:"role"`
	Rules       []azRule `toml:"rule"`
}

var (
	ruleNameRe = regexp.MustCompile(`^(deny|ask|allow)-[0-9a-f]{8}(-[0-9]+)?$`)
	permRe     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}:\*$`)
	roleNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	headerRe   = regexp.MustCompile(`^# DRAFT from Muster census \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ; review before use$`)
)

// checkText is what every seed file must be: a draft header first, no
// character that is not printable ASCII, so a name from a file can only
// be there as an escaped literal.
func checkText(t *testing.T, name string, text []byte) {
	t.Helper()
	if !utf8.Valid(text) || !bytes.HasSuffix(text, []byte("\n")) {
		t.Fatalf("%s: not UTF-8 or no final newline", name)
	}
	lines := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
	if !headerRe.MatchString(lines[0]) {
		t.Errorf("%s: first line %q", name, lines[0])
	}
	for i, line := range lines {
		for _, r := range line {
			if r < 0x20 || r > 0x7e {
				t.Errorf("%s:%d: %U in %q; a file is printable ASCII", name, i+1, r, line)
			}
		}
	}
}

func strictToml(text []byte, v any) error {
	dec := toml.NewDecoder(bytes.NewReader(text))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func checkPolicy(t *testing.T, text []byte) *dpFile {
	t.Helper()
	checkText(t, "policy", text)
	var f dpFile
	if err := strictToml(text, &f); err != nil {
		t.Fatalf("policy does not parse: %v\n%s", err, text)
	}
	if f.Mode != "monitor" || f.MCP.Default != "deny" {
		t.Errorf("mode %q default %q, want a draft in monitor mode that denies the rest", f.Mode, f.MCP.Default)
	}
	seen := map[string]bool{}
	phase := 0 // deny, then ask (log), then allow
	for i := range f.MCP.Rules {
		r := &f.MCP.Rules[i]
		if !ruleNameRe.MatchString(r.Name) || seen[r.Name] {
			t.Errorf("rule name %q is odd or repeated", r.Name)
		}
		seen[r.Name] = true
		want := map[string]string{"deny": "deny", "ask": "log", "allow": "allow"}[strings.SplitN(r.Name, "-", 2)[0]]
		if r.Action != want {
			t.Errorf("rule %s has action %q, want %q", r.Name, r.Action, want)
		}
		p := map[string]int{"deny": 0, "log": 1, "allow": 2}[r.Action]
		if p < phase {
			t.Errorf("rule %s comes after a rule of a later kind", r.Name)
		}
		phase = max(phase, p)
		var err error
		if r.cond, err = parseCEL(r.When, "server", "tool"); err != nil {
			t.Errorf("rule %s: %v: %s", r.Name, err, r.When)
		}
	}
	return &f
}

func checkAuthz(t *testing.T, text []byte) *azFile {
	t.Helper()
	checkText(t, "authz", text)
	var f azFile
	if err := strictToml(text, &f); err != nil {
		t.Fatalf("authz policy does not parse: %v\n%s", err, text)
	}
	if f.Anonymous != "deny" || f.ApprovalTTL != "10m" || f.Approvers != 1 {
		t.Errorf("settings %q %q %d", f.Anonymous, f.ApprovalTTL, f.Approvers)
	}
	if len(f.Roles) > 256 || len(f.Rules) > 256 {
		t.Errorf("%d roles, %d rules: over VEIL's limits", len(f.Roles), len(f.Rules))
	}
	names := map[string]bool{}
	for _, r := range f.Roles {
		if !roleNameRe.MatchString(r.Name) || names[r.Name] {
			t.Errorf("role name %q is odd or repeated", r.Name)
		}
		names[r.Name] = true
		if len(r.Allow)+len(r.Ask) > 512 {
			t.Errorf("role %s has too many permissions", r.Name)
		}
		for _, p := range slices.Concat(r.Allow, r.Ask) {
			if !permRe.MatchString(p) || strings.HasPrefix(p, "*") {
				t.Errorf("role %s: %q is not a permission for one server", r.Name, p)
			}
		}
	}
	seen := map[string]bool{}
	for i := range f.Rules {
		r := &f.Rules[i]
		if !ruleNameRe.MatchString(r.Name) || seen[r.Name] {
			t.Errorf("rule name %q is odd or repeated", r.Name)
		}
		seen[r.Name] = true
		if r.Effect != "deny" && r.Effect != "ask" || !strings.HasPrefix(r.Name, r.Effect) {
			t.Errorf("rule %s has effect %q", r.Name, r.Effect)
		}
		var err error
		if r.cond, err = parseCEL(r.When, "call.server", "call.tool"); err != nil {
			t.Errorf("rule %s: %v: %s", r.Name, err, r.When)
		}
	}
	return &f
}

// dpDecision is what the data plane does with one call, as VEIL decides it.
type dpDecision struct {
	Denied  string // the rule, or "default"
	Allowed string // the rule that allowed it
	Noted   []string
}

func (f *dpFile) decide(server, tool string) dpDecision {
	var d dpDecision
	vars := map[string]string{"server": server, "tool": tool}
	for _, r := range f.MCP.Rules {
		if !r.cond.eval(vars) {
			continue
		}
		switch r.Action {
		case "deny":
			d.Denied = r.Name
			return d
		case "allow":
			d.Allowed = r.Name
			return d
		default:
			d.Noted = append(d.Noted, r.Name)
		}
	}
	if f.MCP.Default == "deny" {
		d.Denied = "default"
	}
	return d
}

func glob(pattern, s string) bool {
	if p, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(s, p)
	}
	return pattern == s
}

// decide is AgentShield's order for an agent with these roles: a deny rule
// denies; no role giving the call denies; an ask rule or a role's ask asks;
// the rest is allowed.
func (f *azFile) decide(roles []string, server, tool string) string {
	vars := map[string]string{"call.server": server, "call.tool": tool}
	var askRule bool
	for _, r := range f.Rules {
		if r.cond.eval(vars) {
			if r.Effect == "deny" {
				return "deny"
			}
			askRule = true
		}
	}
	var allowed, asked bool
	for _, role := range f.Roles {
		if !slices.Contains(roles, role.Name) {
			continue
		}
		for _, p := range role.Allow {
			s, _, _ := strings.Cut(p, ":")
			allowed = allowed || glob(s, server)
		}
		for _, p := range role.Ask {
			s, _, _ := strings.Cut(p, ":")
			asked = asked || glob(s, server)
		}
	}
	switch {
	case !allowed && !asked:
		return "deny"
	case askRule || asked:
		return "ask"
	}
	return "allow"
}
