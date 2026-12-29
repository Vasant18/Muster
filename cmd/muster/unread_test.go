package main

import (
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/repo"
	"github.com/Vasant18/muster/internal/walk"
)

func TestUnreadReportsWhatAScanDidNotRead(t *testing.T) {
	limits := []string{walk.ReasonTooMany, walk.ReasonTooDeep, walk.ReasonPathTooLong, walk.ReasonUnreadable, walk.ReasonChanged,
		walk.ReasonBadPath}
	c := &checkout{listed: map[string]bool{}, regular: map[string]bool{}, capped: map[string]bool{"past.py": true}}
	var want []string
	add := func(path, why string, regular, said bool) {
		c.regular[path] = regular
		c.skip(path, why)
		if said {
			want = append(want, path)
		}
	}
	add("folder", walk.ReasonForeignOwner, false, true)
	add("big.lock", walk.ReasonTooLarge, true, false)
	add("CLAUDE.md", walk.ReasonTooLarge, true, true)
	add("past.py", walk.ReasonTooMany, true, false)
	for _, why := range limits {
		add(why+".py", why, true, true)
	}
	scan := repo.Result{}
	unread("acme", "widgets", c, &scan)
	var got []string
	for _, n := range scan.Notes {
		got = append(got, n.Path.Raw())
		if !slices.ContainsFunc(scan.Records, func(r model.Record) bool { return r.RecordID() == n.Source }) {
			t.Errorf("%s: the note has no source", n.Path.Raw())
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("said %q, want %q", got, want)
	}
}
