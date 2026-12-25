package parse

// duplicateNotes notes every repeat of a key in a map after the first, with
// its JSON Pointer and position, up to maxDuplicateNotes per file.
func duplicateNotes(root *Node) []Note {
	var notes []Note
	capped := false
	root.Walk(func(ptr string, n *Node) bool {
		if capped {
			return false
		}
		if n.Kind != Map || len(n.Entries) < 2 {
			return true
		}
		seen := make(map[string]bool, len(n.Entries))
		for _, e := range n.Entries {
			if !seen[e.Key] {
				seen[e.Key] = true
				continue
			}
			if len(notes) == maxDuplicateNotes {
				notes = append(notes, Note{Reason: NoteMoreNotes, Pointer: ptr})
				capped = true
				return false
			}
			notes = append(notes, Note{Reason: NoteDuplicateKey, Line: e.Line, Col: e.Col, Pointer: ptr + "/" + EscapePointer(e.Key)})
		}
		return true
	})
	return notes
}
