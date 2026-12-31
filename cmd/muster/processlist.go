package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/procs"
	"github.com/Vasant18/muster/internal/redact/scrub"
)

// processList is the operator's file, read and ready for the bundle.
type processList struct {
	raw   []byte
	size  int64
	mode  os.FileMode
	mtime time.Time
}

// readProcessList reads the first bytes of the file the operator named. It
// takes a regular file only, never a link, and stops at the size limit.
func readProcessList(name string) (*processList, error) {
	lfi, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, refuse("process-list-not-a-regular-file")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ofi, err := sameAsListed(lfi, f)
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, procs.MaxBytes+1))
	if err != nil {
		return nil, err
	}
	return &processList{raw: raw, size: ofi.Size(), mode: ofi.Mode().Perm(), mtime: ofi.ModTime()}, nil
}

// sameAsListed refuses a file that is not the one Lstat described: the name
// was swapped between the two calls.
func sameAsListed(lfi os.FileInfo, f *os.File) (os.FileInfo, error) {
	ofi, err := f.Stat()
	if err != nil || !os.SameFile(lfi, ofi) {
		return nil, refuse("process-list-changed")
	}
	return ofi, nil
}

// addProcessList puts the list in the bundle as one file, redacted like every
// other. Muster does not read the process table: this is the operator's file.
func (c *collector) addProcessList(pl *processList) {
	if len(c.files) >= maxBundleFiles {
		c.full = true
		c.notes = append(c.notes, fmt.Sprintf("the bundle holds at most %d files; the process list was not added", maxBundleFiles))
		return
	}
	prep := procs.Prepare(pl.raw)
	cut := prep.Left > 0 || pl.size > int64(len(pl.raw))
	out := scrub.File(c.eng, prep.Text, "process-list", c.key, parse.Limits{MaxBytes: maxCollectFile, Clock: c.a.clock})
	if out.Drop != "" {
		c.skip(procs.Path, out.Drop)
		c.a.say("the process list was not kept: %s", term(out.Drop))
		return
	}
	if len(out.Text) > maxMemberBytes {
		c.skip(procs.Path, "too-large")
		c.a.say("the process list was not kept: it is too large once redacted")
		return
	}
	orig := pl.size
	c.files = append(c.files, bundle.File{
		Path: model.T(procs.Path), Kind: procs.Kind, OrigSize: &orig, Mode: fmt.Sprintf("%04o", pl.mode),
		MTime:      pl.mtime.UTC().Truncate(time.Second).Format(time.RFC3339),
		Redactions: &bundle.Redactions{Textual: out.Textual, Structural: out.Structural}, Truncated: cut,
	})
	c.contents = append(c.contents, out.Text)
	l := procs.Parse(out.Text)
	c.a.say("process list: %d records", len(l.Entries))
	for _, n := range procs.Notes("", l.Counts, procs.MatchCounts{}) {
		c.a.say("process list: %s", term(n.Message.Raw()))
	}
	if cut {
		c.a.say("process list: %s", term(procs.CollectedCutNote("", pl.size).Message.Raw()))
	}
}
