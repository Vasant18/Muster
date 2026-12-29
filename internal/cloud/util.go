package cloud

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// ownerKeys are the tag, label and annotation names that declare an owner.
var ownerKeys = []string{"owner", "muster-owner", "contact"}

// ownerKey returns the normal form of a tag name that declares an owner.
func ownerKey(k string) (string, bool) {
	l := strings.ToLower(strings.TrimSpace(k))
	return l, slices.Contains(ownerKeys, l)
}

// ownerTags picks the owner declarations out of a map of tags.
func ownerTags(tags []pair, from string) []OwnerTag {
	var out []OwnerTag
	for _, t := range tags {
		if k, ok := ownerKey(t.k); ok && t.v != "" {
			out = append(out, OwnerTag{Name: k, Value: t.v, From: from})
		}
	}
	return out
}

// muster-repo names the repository an agent is built from.
func repoTag(tags []pair) string {
	for _, t := range tags {
		if strings.EqualFold(strings.TrimSpace(t.k), "muster-repo") {
			return t.v
		}
	}
	return ""
}

// listOrOne reads a member that may be a string or a list of strings, as the
// action and resource members of a policy statement are. A member of another
// kind, or an item of one, is flagged and read as absent.
func (c *cur) listOrOne(n node, key string) (vals []string, present bool) {
	v := c.f.get(n, key)
	if v == nil {
		return nil, false
	}
	switch v.Kind {
	case parse.String:
		if v.Cut {
			c.flag(key)
			return nil, true
		}
		return []string{v.Value}, true
	case parse.List:
		for _, it := range c.f.items(v) {
			if it.Kind != parse.String || it.Cut {
				c.flag(key)
				continue
			}
			vals = append(vals, it.Value)
		}
		return vals, true
	}
	c.flag(key)
	return nil, true
}

// dedupe removes repeats and keeps the order.
func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := in[:0:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func upsert(list []string, v string) []string {
	if v == "" || slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}
