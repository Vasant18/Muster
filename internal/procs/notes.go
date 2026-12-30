package procs

import (
	"strconv"

	"github.com/Vasant18/muster/internal/model"
)

// Note reasons. Every one is an MS-900 note on the list's own source.
const (
	ReasonCut        = "process-list-cut"
	ReasonLong       = "process-list-line-length"
	ReasonUnreadable = "process-list-unreadable"
	ReasonEntries    = "process-list-entries"
	ReasonDuplicate  = "process-list-duplicate-pid"
	ReasonArgs       = "process-list-args"
	ReasonKeys       = "process-list-unknown-keys"
	ReasonNoPath     = "process-list-no-path"
	ReasonAmbiguous  = "process-list-ambiguous"
	ReasonRepeated   = "process-list-repeated"
)

// Notes makes one note for each count that is not zero. A note carries its
// count in words Muster wrote and nothing from the list.
func Notes(src model.ID, c Counts, m MatchCounts) []model.Note {
	n := strconv.Itoa
	var out []model.Note
	add := func(count int, reason, msg string) {
		if count > 0 {
			out = append(out, model.Note{Rule: "MS-900", Reason: reason, Source: src, Path: model.T(Path), Message: model.T(msg)})
		}
	}
	add(c.CutBytes, ReasonCut, n(c.CutBytes)+" bytes in "+n(c.CutLines)+" lines after the limit of "+n(MaxBytes)+" bytes or "+n(MaxLines)+" lines were not read")
	add(c.LongLines, ReasonLong, n(c.LongLines)+" lines over "+n(MaxLineBytes)+" bytes were not read")
	add(c.Unreadable, ReasonUnreadable, n(c.Unreadable)+" lines were not a process record or held text that cannot be shown, and were not read")
	add(c.OverEntries, ReasonEntries, n(c.OverEntries)+" records after the limit of "+n(MaxEntries)+" were not used")
	add(c.DuplicatePID, ReasonDuplicate, n(c.DuplicatePID)+" records were not used because their pid appears more than once")
	add(c.ArgsCut, ReasonArgs, n(c.ArgsCut)+" records had more than "+n(MaxArgs)+" arguments; the rest were not kept")
	add(c.UnknownKeys, ReasonKeys, n(c.UnknownKeys)+" records had keys the format does not define; the keys were not read")
	add(m.NoPath, ReasonNoPath, n(m.NoPath)+" records named the program of an agent without a path and were not used")
	add(m.Ambiguous, ReasonAmbiguous, n(m.Ambiguous)+" records fit a server that more than one agent uses and were not used")
	return out
}

// CollectedCutNote is the note for a list that `muster collect` cut: only its
// first lines are in the bundle, and the list was orig bytes long.
func CollectedCutNote(src model.ID, orig int64) model.Note {
	msg := "the list was " + strconv.FormatInt(orig, 10) + " bytes; only the lines within " + strconv.Itoa(MaxBytes) +
		" bytes and " + strconv.Itoa(MaxLines) + " lines were collected"
	return model.Note{Rule: "MS-900", Reason: ReasonCut, Source: src, Path: model.T(Path), Message: model.T(msg)}
}
