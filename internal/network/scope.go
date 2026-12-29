package network

import (
	"errors"
	"net/netip"
	"strings"
)

// Scope says which addresses and names are a tenant's own.
type Scope struct {
	Prefixes []netip.Prefix
	Suffixes []string // with the leading dot, lower case
	Shared   map[netip.Addr]bool
}

// ErrScope is returned for a scope or shared list that does not follow its format.
var ErrScope = errors.New("network: bad scope entry")

const maxScopeEntries = 1000

// ParseScope reads network_scope: CIDR networks and name suffixes with a
// leading dot.
func ParseScope(entries []string) ([]netip.Prefix, []string, error) {
	if len(entries) > maxScopeEntries {
		return nil, nil, ErrScope
	}
	var prefixes []netip.Prefix
	var suffixes []string
	for _, e := range entries {
		if strings.HasPrefix(e, ".") {
			n, ok := ValidName(e[1:])
			if !ok || strings.HasSuffix(e, ".") {
				return nil, nil, ErrScope
			}
			suffixes = append(suffixes, "."+n)
			continue
		}
		p, err := netip.ParsePrefix(e)
		if err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() || p.Bits() == 0 {
			return nil, nil, ErrScope
		}
		prefixes = append(prefixes, p.Masked())
	}
	return prefixes, suffixes, nil
}

// ParseShared reads network_shared: addresses of resolvers, NAT gateways and
// proxies.
func ParseShared(entries []string) (map[netip.Addr]bool, error) {
	if len(entries) > maxScopeEntries {
		return nil, ErrScope
	}
	out := map[netip.Addr]bool{}
	for _, e := range entries {
		a, ok := ParseAddr(e)
		if !ok {
			return nil, ErrScope
		}
		out[a] = true
	}
	return out, nil
}

// NewScope builds a Scope from the tenant's three lists.
func NewScope(scope, shared []string) (Scope, error) {
	p, s, err := ParseScope(scope)
	if err != nil {
		return Scope{}, err
	}
	sh, err := ParseShared(shared)
	if err != nil {
		return Scope{}, err
	}
	return Scope{Prefixes: p, Suffixes: s, Shared: sh}, nil
}

// Empty reports whether the tenant said nothing is its own.
func (s Scope) Empty() bool { return len(s.Prefixes) == 0 && len(s.Suffixes) == 0 }

func (s Scope) hasAddress(a netip.Addr) bool {
	for _, p := range s.Prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Suffix result of checking a name.
const (
	nameInScope = iota
	nameOutOfScope
	nameUnscoped
)

// checkName places a valid lower-case name. A name with no dot is a short host
// name and cannot be checked.
func (s Scope) checkName(n string) int {
	if !strings.Contains(n, ".") {
		return nameUnscoped
	}
	for _, suf := range s.Suffixes {
		if strings.HasSuffix(n, suf) || n == suf[1:] {
			return nameInScope
		}
	}
	return nameOutOfScope
}

// NameWithSuffix lists the names a recorded host name stands for: itself, and
// itself followed by each scope suffix.
func (s Scope) NameWithSuffix(host string) []string {
	out := []string{host}
	for _, suf := range s.Suffixes {
		out = append(out, host+suf)
	}
	return out
}
