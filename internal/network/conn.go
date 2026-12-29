package network

import "net/netip"

// connIndex remembers which lookups answered which address for which client,
// so that a connection (which carries no name) can be joined to a lookup.
type connIndex struct {
	m     map[pairKey][]span
	spans int
}

type pairKey struct{ client, resp netip.Addr }

type span struct {
	entry    int32 // the AI entry, or -1 for a name that is not on the list
	from, to int64
}

const maxSpansPerPair = 1024

func newConnIndex() *connIndex { return &connIndex{m: map[pairKey][]span{}} }

// add remembers a lookup that answered resp for client at time from, good for
// the given number of seconds. Overlapping spans of one entry are merged, so
// the result does not depend on the order lookups arrive in.
func (c *connIndex) add(client, resp netip.Addr, entry int32, from, secs int64) error {
	k := pairKey{client, resp}
	list, known := c.m[k]
	if !known && len(c.m) >= lim.remembered {
		return refuse(CodeTooLarge, "", "more than %d addresses remembered to join connections to lookups", lim.remembered)
	}
	n := span{entry: entry, from: from, to: from + secs}
	for i := 0; i < len(list); {
		s := list[i]
		if s.entry == entry && s.from <= n.to && n.from <= s.to {
			n.from, n.to = min(n.from, s.from), max(n.to, s.to)
			list = append(list[:i], list[i+1:]...)
			c.spans--
			continue
		}
		i++
	}
	if len(list) >= maxSpansPerPair {
		return refuse(CodeTooLarge, "", "one client looked up one address in more than %d separate periods", maxSpansPerPair)
	}
	c.m[k] = append(list, n)
	c.spans++
	return nil
}

// at lists the entries whose lookups cover time t for the pair.
func (c *connIndex) at(client, resp netip.Addr, t int64) (entries []int32) {
	for _, s := range c.m[pairKey{client, resp}] {
		if t >= s.from && t <= s.to {
			entries = append(entries, s.entry)
		}
	}
	return entries
}
