package network

import (
	"net/netip"
	"strconv"
	"strings"
)

// ParseAddr reads a client address in any spelling and returns its canonical
// form. IPv6 is compressed and lower case, an IPv4-mapped address becomes IPv4.
// A zone, a port, a bracket, a prefix length, a leading zero in an octet, a
// name, the unspecified address, a multicast address and a loopback address are
// refused.
func ParseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || !a.IsValid() {
		return netip.Addr{}, false
	}
	return a, true
}

// SplitHostPort removes a port from "address:port" and "[address]:port" when
// the rest is an address. A bare IPv6 address has colons and no port.
func SplitHostPort(s string) string {
	if strings.HasPrefix(s, "[") {
		host, rest, ok := strings.Cut(s[1:], "]")
		if ok && (rest == "" || isPort(strings.TrimPrefix(rest, ":")) && strings.HasPrefix(rest, ":")) {
			return host
		}
		return s
	}
	if host, port, ok := strings.Cut(s, ":"); ok && !strings.Contains(port, ":") && isPort(port) {
		if _, err := netip.ParseAddr(host); err == nil {
			return host
		}
	}
	return s
}

func isPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 0 && n <= 65535 && s != "" && s[0] != '+' && s[0] != '-'
}

// usableAsEvidence reports whether an address can identify a host: a
// link-local address means nothing outside its link.
func usableAsEvidence(a netip.Addr) bool {
	return a.IsValid() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast() && !a.IsMulticast()
}

// UsableAsEvidence is usableAsEvidence for callers outside the package.
func UsableAsEvidence(a netip.Addr) bool { return usableAsEvidence(a) }
