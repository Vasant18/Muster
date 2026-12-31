package model

import (
	"strings"
	"unicode"
)

// Unreadable reports a character that a permission rule cannot show: a
// control, format or line separator character, or a broken one.
func Unreadable(r rune) bool {
	if r >= 0x20 && r < 0x7f {
		return false
	}
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == unicode.ReplacementChar
}

// Hidden stands in a rule for a character it cannot show. No name a tool or
// server really has holds it, so a rule with it can allow and never refuse.
const Hidden = unicode.ReplacementChar

// RuleText is a rule with each unreadable character shown as Hidden, so that
// a hidden character never takes a rule out of the analysis.
func RuleText(s string) string {
	return strings.Map(func(r rune) rune {
		if Unreadable(r) {
			return Hidden
		}
		return r
	}, s)
}

// RuleName is a tool or server name as a rule can write it.
func RuleName(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '(' || r == ')' {
			return Hidden
		}
		return r
	}, RuleText(s))
}
